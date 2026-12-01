// Copyright (c) 2026 MakeMyTechnology. All rights reserved.
//
package codegen

import (
	"sort"
	"strings"

	"github.com/dave/jennifer/jen"
	"github.com/makemytechnology/asn1go/pkg/ast"
	"github.com/makemytechnology/asn1go/pkg/resolver"
)

// namedTypeTag returns the `aper:"..."` content for a named type's intrinsic
// constraints (e.g. ProtocolIE-ID = INTEGER (0..65535) -> "valueLB:0,valueUB:65535").
func (g *Generator) namedTypeTag(typeName string) string {
	resolved := g.resolveNamedConstraint(ast.TypeReference{TypeName: typeName})
	c := ast.ComponentType{Type: resolved}
	return g.buildAperTagComponent(c, false, nil)
}

type altByName struct {
	Name string
	Type string
	// Builtin is set when the IE's TYPE is an inline builtin
	// (e.g. "TYPE OCTET STRING") rather than a named type reference.
	// Such IEs have no type name to borrow, so Name is derived from the
	// IE's &id instead — which is also what the Id* constant uses, so
	// the id->alternative lookup stays consistent.
	Builtin ast.Type
}

// emitValueChoiceLookup writes a method on the Value type that maps an ID
// integer to the Present alternative index. The runtime invokes it during
// decode of a directChoice open-type so it knows which alternative to read.
// entryIDName returns an object-set entry's &id value reference name
// (e.g. "id-NGAP-Message"), used to name alternatives whose TYPE is an
// inline builtin and therefore has no type name of its own.
func entryIDName(e resolver.ObjectEntry) string {
	idField, ok := e.Fields["&id"]
	if !ok {
		return ""
	}
	if vr, ok := idField.Value.(ast.ValueRef); ok {
		return vr.Name
	}
	return idField.ObjectRef
}

// builtinGoType maps an inline builtin ASN.1 type to its Go
// representation, mirroring the named-type emission in generator.go so
// an inline "TYPE OCTET STRING" yields the same Go type a named
// OCTET STRING would.
func (g *Generator) builtinGoType(t ast.Type) *jen.Statement {
	switch t.(type) {
	case ast.OctetStringType:
		return jen.Index().Byte()
	case ast.BitStringType:
		return jen.Qual(g.runtimePath(), "BitString")
	case ast.IntegerType:
		return jen.Int64()
	case ast.BooleanType:
		return jen.Bool()
	case ast.CharStringType:
		return jen.String()
	default:
		// Unknown builtin: []byte keeps the IE present and carryable
		// rather than silently dropping it (the bug this fixes).
		return jen.Index().Byte()
	}
}

func (g *Generator) emitValueChoiceLookup(f *jen.File, rs *resolver.ResolvedObjectSet, goName string, alts []altByName) {
	// Build a map of id valueRef name -> alternative type name.
	idToType := map[string]string{}
	for _, e := range rs.Entries {
		idField, ok := e.Fields["&id"]
		if !ok {
			continue
		}
		var idName string
		if vr, ok := idField.Value.(ast.ValueRef); ok {
			idName = vr.Name
		} else if idField.ObjectRef != "" {
			idName = idField.ObjectRef
		}
		if idName == "" {
			continue
		}
		// "&Value" field — what type does this entry's value hold?
		valField, ok := e.Fields[g.valueFieldName(rs)]
		if !ok {
			continue
		}
		if _, isRef := valField.Type.(ast.TypeReference); !isRef {
			// Mirror the alts loop exactly: no type -> no alternative,
			// so no lookup entry either (a lookup pointing at a
			// Present constant that was never emitted would not compile).
			if valField.Type == nil {
				continue
			}
			idToType[idName] = strings.TrimPrefix(idName, "id-")
			continue
		}
		if tr, ok := valField.Type.(ast.TypeReference); ok {
			idToType[idName] = tr.TypeName
		}
	}
	if len(idToType) == 0 {
		return
	}
	// Sorted id-name order keeps emitted case order byte-deterministic.
	sortedIDNames := make([]string, 0, len(idToType))
	for k := range idToType {
		sortedIDNames = append(sortedIDNames, k)
	}
	sort.Strings(sortedIDNames)
	f.Func().Params(jen.Op("*").Id(goName)).Id("APERAlternativeForID").Params(
		jen.Id("id").Int64(),
	).Int().BlockFunc(func(grp *jen.Group) {
		grp.Switch(jen.Id("id")).BlockFunc(func(sw *jen.Group) {
			for _, a := range alts {
				// Find every id that maps to this alternative type.
				for _, idName := range sortedIDNames {
					tname := idToType[idName]
					// Named alternatives are matched by TYPE name.
					// Inline-builtin alternatives have no type name at
					// all — they were named from the IE id — so match
					// those by NAME instead, or their id would get no
					// case and decode-by-id could never resolve them.
					want := a.Type
					if a.Builtin != nil {
						want = a.Name
					}
					if tname != want {
						continue
					}
					sw.Case(jen.Int64().Parens(jen.Id(GoName(idName)))).Block(
						jen.Return(jen.Id(goName + "Present" + GoName(a.Name))),
					)
				}
			}
		})
		grp.Return(jen.Lit(0))
	})
}

// valueFieldName returns the class field name that corresponds to the open-type
// "value" slot (typically "&Value" in 3GPP).
func (g *Generator) valueFieldName(rs *resolver.ResolvedObjectSet) string {
	for _, cf := range rs.Class.Fields {
		if cf.Kind == ast.TypeField {
			return cf.Name
		}
	}
	return "&Value"
}

// emitObjectSetChoices emits, for each resolved object set, a typed CHOICE-
// like Go struct that represents the union of all "Value" alternatives. This
// is the core 3GPP "open-type-on-table-constraint" unlock: given
//
//	NGSetupRequestIEs NGAP-PROTOCOL-IES ::= {
//	    { ID id-GlobalRANNodeID  CRITICALITY reject  TYPE GlobalRANNodeID ...} |
//	    { ID id-RANNodeName      CRITICALITY ignore  TYPE RANNodeName     ...} |
//	    ...
//	}
//
// we emit:
//
//	type NGSetupRequestIEsValue struct {
//	    Present int
//	    GlobalRANNodeID *GlobalRANNodeID
//	    RANNodeName     *RANNodeName
//	    ...
//	}
//	const (
//	    NGSetupRequestIEsValuePresentNothing         = 0
//	    NGSetupRequestIEsValuePresentGlobalRANNodeID = 1
//	    ...
//	)
//
// and a companion Entry struct with Id / Criticality / Value that mirrors the
// ProtocolIE-Field expansion.
func (g *Generator) emitObjectSetChoices(f *jen.File, sets map[string]*resolver.ResolvedObjectSet) {
	// Iterate in sorted key order so generated output is byte-deterministic.
	// Map iteration order in Go is intentionally randomized.
	keys := make([]string, 0, len(sets))
	for k := range sets {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		rs := sets[k]
		g.emitValueChoice(f, rs)
		g.emitEntryStruct(f, rs)
	}
}

func (g *Generator) emitValueChoice(f *jen.File, rs *resolver.ResolvedObjectSet) {
	// Find the class field of kind TypeField (the "&Value" open type).
	valueField := ""
	for _, cf := range rs.Class.Fields {
		if cf.Kind == ast.TypeField {
			valueField = cf.Name
			break
		}
	}
	if valueField == "" {
		return
	}

	goName := GoName(rs.Name) + "Value"
	var fields []jen.Code
	fields = append(fields, jen.Id("Present").Int())

	// Dedup alternatives by their Type name (same type can appear for multiple IDs).
	seen := map[string]bool{}
	var alts []altByName
	for _, e := range rs.Entries {
		of, ok := e.Fields[valueField]
		if !ok {
			continue
		}
		// An IE's TYPE is either a named reference (borrow its name) or
		// an inline builtin such as "TYPE OCTET STRING". Inline builtins
		// used to fall through this switch with an empty typeName and be
		// silently dropped — omitting even MANDATORY IEs from the
		// generated message with no error (e.g. NGAP-Message in
		// RerouteNASRequest, which broke NAS Reroute entirely). Name
		// those from the IE id and carry the builtin type through.
		alt := altByName{}
		switch t := of.Type.(type) {
		case ast.TypeReference:
			alt.Name, alt.Type = t.TypeName, t.TypeName
		default:
			// of.Type is nil for entries that carry no value type at
			// all (open/ANY-defined-by object sets in NGAP-IEs). Those
			// have nothing to emit — skipping them is the pre-existing
			// behaviour and must be preserved, otherwise the field is
			// emitted as "*" with no type and the module fails to
			// format ("expected type, found '}'").
			if of.Type == nil {
				continue
			}
			idName := entryIDName(e)
			if idName == "" {
				continue // genuinely unnameable — nothing sensible to emit
			}
			alt.Name = strings.TrimPrefix(idName, "id-")
			alt.Builtin = of.Type
		}
		if alt.Name == "" || seen[alt.Name] {
			continue
		}
		seen[alt.Name] = true
		alts = append(alts, alt)
	}
	for _, a := range alts {
		var field *jen.Statement
		if a.Builtin != nil {
			// Inline builtin: emit its Go representation directly.
			field = jen.Id(GoFieldName(a.Name)).Op("*").Add(g.builtinGoType(a.Builtin))
		} else {
			field = jen.Id(GoFieldName(a.Name)).Op("*").Id(GoName(a.Type))
			if tag := g.namedTypeTag(a.Type); tag != "" {
				field = field.Tag(map[string]string{"aper": tag})
			}
		}
		fields = append(fields, field)
	}
	f.Type().Id(goName).Struct(fields...)

	// Emit an id-to-alternative lookup so the runtime can decode the
	// directChoice open-type using the sibling Id field.
	g.emitValueChoiceLookup(f, rs, goName, alts)

	f.Const().DefsFunc(func(grp *jen.Group) {
		grp.Id(goName + "PresentNothing").Op("=").Lit(0)
		for i, a := range alts {
			grp.Id(goName + "Present" + GoName(a.Name)).Op("=").Lit(i + 1)
		}
	})
}

func (g *Generator) emitEntryStruct(f *jen.File, rs *resolver.ResolvedObjectSet) {
	// Discover the id / criticality / presence field types by walking the class.
	var idType, critType, presType string
	for _, cf := range rs.Class.Fields {
		if cf.Kind != ast.FixedTypeValueField {
			continue
		}
		switch t := cf.Type.(type) {
		case ast.TypeReference:
			switch {
			case idType == "":
				idType = t.TypeName
			case critType == "":
				critType = t.TypeName
			case presType == "":
				presType = t.TypeName
			}
		}
	}
	if idType == "" {
		return
	}
	goEntry := GoName(rs.Name) + "Entry"
	var fields []jen.Code
	idTag := g.namedTypeTag(idType)
	idField := jen.Id("Id").Id(GoName(idType))
	if idTag != "" {
		idField = idField.Tag(map[string]string{"aper": idTag})
	}
	fields = append(fields, idField)
	if critType != "" {
		critTag := g.namedTypeTag(critType)
		critField := jen.Id("Criticality").Id(GoName(critType))
		if critTag != "" {
			critField = critField.Tag(map[string]string{"aper": critTag})
		}
		fields = append(fields, critField)
	}
	// Value is the table-constrained open type. The "directChoice" marker
	// tells the runtime to encode JUST the selected alternative (without a
	// CHOICE index), then wrap it in an open-type length prefix. This matches
	// the 3GPP wire format where the alternative is selected by the &id field
	// at the receiver.
	fields = append(fields,
		jen.Id("Value").Id(GoName(rs.Name)+"Value").Tag(map[string]string{"aper": "openType,directChoice"}),
	)
	// Presence is class metadata (used by the sender to decide whether to
	// include the IE) and is NOT encoded on the wire. Tag it `aperSkip` so
	// the runtime ignores it.
	if presType != "" {
		fields = append(fields, jen.Id("Presence").Id(GoName(presType)).Tag(map[string]string{"aper": "skip"}))
	}
	f.Type().Id(goEntry).Struct(fields...)

	// Also emit a const block with each known id->name mapping (helpful for
	// callers building messages) — only when the id field's value resolved to
	// a ValueRef (e.g. id-GlobalRANNodeID).
	f.Const().DefsFunc(func(grp *jen.Group) {
		for _, e := range rs.Entries {
			idField, ok := e.Fields["&id"]
			if !ok {
				continue
			}
			var name string
			if vr, ok := idField.Value.(ast.ValueRef); ok {
				name = vr.Name
			} else if idField.ObjectRef != "" {
				name = idField.ObjectRef
			}
			if name == "" {
				continue
			}
			// Map a marker constant to the id reference for callers.
			grp.Id(GoName(rs.Name) + "Entry" + GoName(name)).Op("=").Id(GoName(name))
		}
	})
}
