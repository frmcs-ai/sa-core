// Copyright (c) 2026 MakeMyTechnology. All rights reserved.
//
package codegen

import (
	"github.com/dave/jennifer/jen"
	"github.com/makemytechnology/pfcpgen/pkg/schema"
	"strings"
)

// generateMessage emits the per-message struct + Encode / Decode.
//
// Struct layout:
//
//	type Foo struct {
//	    SEID           uint64   // only when HasSEID
//	    SequenceNumber uint32   // 24-bit sequence number
//	    Priority       uint8    // 4-bit priority (optional)
//	    ... one field per IE (pointer for optional, slice for multiple) ...
//	}
//
// Encode: builds a PFCP header + concatenated IE TLVs.
// Decode: takes the payload (after ParseHeader) and walks IEs dispatching on
// type code. Unknown IEs are skipped for forward compatibility.
func (g *Generator) generateMessage(f *jen.File, m schema.MessageDef) {
	name := GoName(m.Name)
	hasCause := false
	for _, ie := range m.IEs {
		if ie.Name == "Cause" {
			hasCause = true
		}
	}

	f.Const().Id("MessageType" + name).Op("=").Lit(int(m.MessageType))

	f.Commentf("// %s — %s", name, m.Description)
	f.Type().Id(name).StructFunc(func(grp *jen.Group) {
		if m.HasSEID {
			grp.Id("SEID").Uint64().Commentf("session endpoint id (header)")
		}
		grp.Id("SequenceNumber").Uint32().Commentf("24-bit")
		grp.Id("Priority").Uint8().Commentf("4-bit, if MP flag set")
		for _, ie := range m.IEs {
			g.emitMemberField(grp, ie)
		}
	})

	// Encode()
	f.Func().Params(jen.Id("m").Op("*").Id(name)).Id("Encode").Params().
		Params(jen.Index().Byte(), jen.Error()).
		BlockFunc(func(grp *jen.Group) {
			grp.If(jen.Id("m").Op("==").Nil()).Block(jen.Return(jen.Nil(), g.qualRuntime("ErrSemanticIncorrect")))
			grp.If(jen.Id("m").Dot("SequenceNumber").Op(">").Lit(0xffffff).Op("||").Id("m").Dot("Priority").Op(">").Lit(15)).Block(jen.Return(jen.Nil(), g.qualRuntime("ErrSemanticIncorrect")))
			if name == "SessionEstablishmentResponse" {
				grp.If(jen.Id("m").Dot("Cause").Dot("Value").Op("==").Lit(1).Op("&&").Id("m").Dot("UPFSEID").Op("==").Nil()).Block(jen.Return(jen.Nil(), g.qualRuntime("ErrConditionalIEMissing")))
			}
			if len(m.IEs) > 0 {
				grp.Id("t").Op(":=").Id("m")
				grp.Id("_").Op("=").Id("t")
			}
			grp.Id("e").Op(":=").Add(g.qualRuntime("NewEncoder")).Call()
			for _, ie := range m.IEs {
				if hasCause && strings.HasSuffix(name, "Response") && ie.Presence == "M" && ie.Name != "Cause" {
					grp.If(jen.Id("m").Dot("Cause").Dot("Value").Op("<").Lit(64)).BlockFunc(func(inner *jen.Group) { g.emitCheckedMemberEncode(inner, ie) })
				} else {
					g.emitCheckedMemberEncode(grp, ie)
				}
			}
			grp.Id("payload").Op(":=").Id("e").Dot("Bytes").Call()
			grp.Id("h").Op(":=").Op("&").Add(g.qualRuntime("Header")).Values(jen.Dict{
				jen.Id("Version"):         jen.Lit(1),
				jen.Id("HasSEID"):         jen.Lit(m.HasSEID),
				jen.Id("MessageType"):     jen.Lit(int(m.MessageType)),
				jen.Id("SequenceNumber"):  jen.Id("m").Dot("SequenceNumber"),
				jen.Id("Priority"):        jen.Id("m").Dot("Priority"),
				jen.Id("MessagePriority"): jen.Id("m").Dot("Priority").Op("!=").Lit(0),
			})
			if m.HasSEID {
				grp.Id("h").Dot("SEID").Op("=").Id("m").Dot("SEID")
			}
			// Length is the number of bytes after the 4-octet basic header.
			// That equals (header - 4) + payload.
			grp.If(jen.Len(jen.Id("payload")).Op("+").Id("h").Dot("HeaderSize").Call().Op("-").Lit(4).Op(">").Lit(65535)).Block(jen.Return(jen.Nil(), g.qualRuntime("ErrInvalidLength")))
			grp.Id("h").Dot("Length").Op("=").Uint16().Parens(
				jen.Id("h").Dot("HeaderSize").Call().Op("-").Lit(4).Op("+").Len(jen.Id("payload"))).
				Commentf("bytes after octets 1-4")
			grp.Id("headerBytes").Op(":=").Id("h").Dot("Encode").Call()
			grp.Return(jen.Append(jen.Id("headerBytes"), jen.Id("payload").Op("...")), jen.Nil())
		})

	// Decode(payload []byte) — payload begins at the first IE.
	// The dispatch-switch helper writes into a symbol named `t`, so we alias
	// `t := m` to reuse the same emitter between grouped IEs and messages.
	f.Func().Params(jen.Id("m").Op("*").Id(name)).Id("Decode").
		Params(jen.Id("payload").Index().Byte()).Error().
		BlockFunc(func(grp *jen.Group) {
			grp.Id("next").Op(":=").Id(name).Values(jen.Dict{jen.Id("SequenceNumber"): jen.Id("m").Dot("SequenceNumber"), jen.Id("Priority"): jen.Id("m").Dot("Priority")})
			if m.HasSEID {
				grp.Id("next").Dot("SEID").Op("=").Id("m").Dot("SEID")
			}
			grp.Id("t").Op(":=").Op("&").Id("next")
			grp.Id("_").Op("=").Id("t")
			grp.Id("err").Op(":=").Func().Params().Error().BlockFunc(func(inner *jen.Group) { g.emitRuledDecode(inner, "payload", m.IEs, m.Name) }).Call()
			grp.If(jen.Id("err").Op("!=").Nil()).Block(jen.Return(jen.Id("err")))
			if name == "SessionEstablishmentResponse" {
				grp.If(jen.Id("next").Dot("Cause").Dot("Value").Op("==").Lit(1).Op("&&").Id("next").Dot("UPFSEID").Op("==").Nil()).Block(jen.Return(g.qualRuntime("NewDecodeError").Call(jen.Lit(name), jen.Lit("UPFSEID"), jen.Lit(57), jen.Lit(0), g.qualRuntime("ErrConditionalIEMissing"))))
			}
			grp.Op("*").Id("m").Op("=").Id("next")
			grp.Return(jen.Nil())
		})

	// Also: the message's Encode emitter uses emitMemberEncode which also
	// references `t` — alias inside Encode too.
}
