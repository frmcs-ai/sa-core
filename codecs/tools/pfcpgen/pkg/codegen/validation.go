package codegen

import (
	"github.com/dave/jennifer/jen"
	"github.com/makemytechnology/pfcpgen/pkg/schema"
	"strings"
)

// rulesLiteral keeps receiver presence/cardinality policy generated from the
// same local specification tables as the fields (TS 29.244 §7.6.6 / §7.6.10).
func (g *Generator) rulesLiteral(members []schema.IEEntry) *jen.Statement {
	items := make([]jen.Code, 0, len(members))
	for _, member := range members {
		tr := g.Repo.IETypes[member.TypeRef]
		items = append(items, jen.Values(jen.Dict{
			jen.Id("Type"): jen.Lit(int(tr.TypeCode)), jen.Id("Name"): jen.Lit(member.Name),
			jen.Id("Mandatory"): jen.Lit(member.Presence == "M"), jen.Id("Multiple"): jen.Lit(member.Multiple),
			jen.Id("Optional"): jen.Lit(member.Presence == "O"),
		}))
	}
	return jen.Index().Add(g.qualRuntime("IERequirement")).Values(items...)
}

func (g *Generator) emitRuledDecode(grp *jen.Group, data string, members []schema.IEEntry, context string) {
	grp.Id("b").Op(":=").Add(g.qualRuntime("NewBuffer")).Call(jen.Id(data))
	grp.Return(jen.Id("b").Dot("ForEachIEWithRules").Call(
		jen.Lit(context), g.rulesLiteral(members), jen.Lit(strings.HasSuffix(context, "Response")),
		jen.Func().Params(jen.Id("ie").Op("*").Add(g.qualRuntime("DecodedIE"))).Error().BlockFunc(func(fn *jen.Group) {
			g.emitMemberDispatchSwitch(fn, members, context)
		}),
	))
}

// emitCheckedMemberEncode propagates nested encode failures to the message
// boundary. The old []byte convenience API is not used by wire encoders.
func (g *Generator) emitCheckedMemberEncode(grp *jen.Group, sub schema.IEEntry) {
	name := GoName(sub.Name)
	tr := g.Repo.IETypes[sub.TypeRef]
	emit := func(gr *jen.Group, ref *jen.Statement) {
		method := "EncodeBytesChecked"
		if tr.GoType != "" {
			method = "EncodeChecked"
		}
		gr.List(jen.Id("value"), jen.Id("err")).Op(":=").Add(ref).Dot(method).Call()
		gr.If(jen.Id("err").Op("!=").Nil()).Block(jen.Return(jen.Nil(), jen.Id("err")))
		gr.If(jen.Id("err").Op("=").Id("e").Dot("EncodeIE").Call(jen.Lit(int(tr.TypeCode)), jen.Id("value")), jen.Id("err").Op("!=").Nil()).Block(jen.Return(jen.Nil(), jen.Id("err")))
	}
	switch {
	case sub.Multiple:
		if sub.Presence == "M" {
			grp.If(jen.Len(jen.Id("t").Dot(name)).Op("==").Lit(0)).Block(jen.Return(jen.Nil(), g.qualRuntime("ErrMandatoryIEMissing")))
		}
		grp.For(jen.Id("i").Op(":=").Range().Id("t").Dot(name)).BlockFunc(func(gr *jen.Group) { emit(gr, jen.Id("t").Dot(name).Index(jen.Id("i"))) })
	case sub.Presence == "M":
		grp.BlockFunc(func(gr *jen.Group) { emit(gr, jen.Id("t").Dot(name)) })
	default:
		grp.If(jen.Id("t").Dot(name).Op("!=").Nil()).BlockFunc(func(gr *jen.Group) { emit(gr, jen.Id("t").Dot(name)) })
	}
}

func (g *Generator) generateCheckedIE(f *jen.File, ie *schema.IETypeDef) {
	if ie.GoType != "" {
		return
	}
	name := GoName(ie.Name)
	f.Comment("EncodeBytesChecked validates the encoded value before it can enter a PFCP message.")
	f.Func().Params(jen.Id("t").Op("*").Id(name)).Id("EncodeBytesChecked").Params().Params(jen.Index().Byte(), jen.Error()).BlockFunc(func(gr *jen.Group) {
		gr.If(jen.Id("t").Op("==").Nil()).Block(jen.Return(jen.Nil(), g.qualRuntime("ErrSemanticIncorrect")))
		if name == "Cause" {
			gr.If(jen.Id("t").Dot("Value").Op("==").Lit(0)).Block(jen.Return(jen.Nil(), g.qualRuntime("ErrSemanticIncorrect")))
		}
		// Validate BEFORE the compatibility encoder can mask a bit field or
		// narrow a length prefix. TS 29.244 §7.6.7 / §7.6.8.
		for _, field := range ie.Fields {
			if field.Spare {
				continue
			}
			ref := func() *jen.Statement { return jen.Id("t").Dot(GoName(field.Name)) }
			fail := func(condition *jen.Statement) {
				gr.If(condition).Block(jen.Return(jen.Nil(), g.qualRuntime("ErrSemanticIncorrect")))
			}
			if ie.Kind != "flag_conditional" {
				if field.Bytes == 3 {
					fail(ref().Op(">").Lit(0xffffff))
				}
				if field.Bits > 0 && field.Bits < 8 {
					fail(ref().Op(">").Lit((1 << field.Bits) - 1))
				}
				continue
			}
			if field.Type == "uint24" {
				fail(ref().Op("!=").Nil().Op("&&").Op("*").Add(ref()).Op(">").Lit(0xffffff))
			}
			if field.Type == "tbcd_digits" {
				gr.If(jen.List(jen.Id("_"), jen.Id("err")).Op(":=").Add(g.qualRuntime("EncodeTBCD")).Call(ref()), jen.Id("err").Op("!=").Nil()).Block(jen.Return(jen.Nil(), jen.Id("err")))
			}
			if field.Type == "utf8" || field.Type == "tbcd_digits" {
				max := 65535
				if field.LengthPrefix == "u8" {
					max = 255
				}
				if field.Type == "tbcd_digits" {
					max *= 2
				}
				fail(jen.Len(ref()).Op(">").Lit(max))
			}
			if field.Type == "smmii_list" {
				fail(jen.Len(ref()).Op(">").Lit(255))
				gr.For(jen.List(jen.Id("_"), jen.Id("body")).Op(":=").Range().Add(ref())).Block(jen.If(jen.Len(jen.Id("body")).Op(">").Lit(65535)).Block(jen.Return(jen.Nil(), g.qualRuntime("ErrInvalidLength"))))
			}
		}
		if name == "ReportingTriggers" || name == "UsageReportTrigger" {
			gr.If(jen.Id("t").Dot("Flags").Op("==").Lit(0)).Block(
				jen.Return(jen.Nil(), g.qualRuntime("ErrSemanticIncorrect")))
		}
		if ie.Grouped {
			gr.Id("e").Op(":=").Add(g.qualRuntime("NewEncoder")).Call()
			for _, sub := range ie.Members {
				g.emitCheckedMemberEncode(gr, sub)
			}
			gr.Id("value").Op(":=").Id("e").Dot("Bytes").Call()
		} else {
			gr.Id("value").Op(":=").Id("t").Dot("EncodeBytes").Call()
		}
		gr.If(jen.Len(jen.Id("value")).Op(">").Lit(65535)).Block(jen.Return(jen.Nil(), g.qualRuntime("ErrInvalidLength")))
		gr.Var().Id("check").Id(name)
		gr.If(jen.Id("err").Op(":=").Id("check").Dot("DecodeBytes").Call(jen.Id("value")), jen.Id("err").Op("!=").Nil()).Block(jen.Return(jen.Nil(), jen.Id("err")))
		gr.Return(jen.Id("value"), jen.Nil())
	})
}
