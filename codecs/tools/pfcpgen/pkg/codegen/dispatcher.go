// Copyright (c) 2026 MakeMyTechnology. All rights reserved.
package codegen

import (
	"github.com/dave/jennifer/jen"
)

// generateDispatcher emits DecodePFCPMessage(data []byte) (interface{}, error).
//
// It parses the header, picks the concrete struct by MessageType, copies the
// header-level fields (SEID, SequenceNumber, Priority) onto it, and calls
// msg.Decode(payload) where payload is the IE section of the PDU.
func (g *Generator) generateDispatcher(f *jen.File) {
	f.Comment("DecodePFCPDatagram validates all FO framing before decoding the bundled messages (TS 29.244 §7.2.2).")
	f.Func().Id("DecodePFCPDatagram").Params(jen.Id("data").Index().Byte()).Params(jen.Index().Interface(), jen.Error()).BlockFunc(func(gr *jen.Group) {
		gr.List(jen.Id("frames"), jen.Id("err")).Op(":=").Add(g.qualRuntime("SplitDatagram")).Call(jen.Id("data"))
		gr.If(jen.Id("err").Op("!=").Nil()).Block(jen.Return(jen.Nil(), jen.Id("err")))
		gr.Var().Id("messages").Index().Interface()
		gr.For(jen.List(jen.Id("_"), jen.Id("frame")).Op(":=").Range().Id("frames")).BlockFunc(func(lp *jen.Group) {
			lp.Id("single").Op(":=").Append(jen.Index().Byte().Values(), jen.Id("frame").Op("..."))
			lp.Id("single").Index(jen.Lit(0)).Op("&^=").Lit(4)
			lp.List(jen.Id("message"), jen.Id("err")).Op(":=").Id("DecodePFCPMessage").Call(jen.Id("single"))
			lp.If(jen.Id("err").Op("!=").Nil()).Block(jen.Return(jen.Nil(), jen.Id("err")))
			lp.Id("messages").Op("=").Append(jen.Id("messages"), jen.Id("message"))
		})
		gr.Return(jen.Id("messages"), jen.Nil())
	})
	f.Func().Id("DecodePFCPMessage").Params(jen.Id("data").Index().Byte()).
		Params(jen.Interface(), jen.Error()).
		BlockFunc(func(grp *jen.Group) {
			grp.List(jen.Id("h"), jen.Id("off"), jen.Id("err")).Op(":=").
				Add(g.qualRuntime("ParseHeader")).Call(jen.Id("data"))
			grp.If(jen.Id("err").Op("!=").Nil()).Block(jen.Return(jen.Nil(), jen.Id("err")))
			grp.If(jen.Id("h").Dot("FollowOn")).Block(jen.Return(jen.Nil(), g.qualRuntime("ErrInvalidLength")))
			grp.Id("payload").Op(":=").Id("data").Index(jen.Id("off"), jen.Lit(4).Op("+").Int().Parens(jen.Id("h").Dot("Length")))
			grp.Switch(jen.Id("h").Dot("MessageType")).BlockFunc(func(sw *jen.Group) {
				for _, m := range g.Repo.Messages {
					mm := m
					sw.Case(jen.Lit(int(mm.MessageType))).BlockFunc(func(cs *jen.Group) {
						cs.Id("msg").Op(":=").Op("&").Id(GoName(mm.Name)).Values()
						cs.If(jen.Id("h").Dot("HasSEID").Op("!=").Lit(mm.HasSEID)).Block(jen.Return(jen.Nil(), g.qualRuntime("ErrSemanticIncorrect")))
						cs.Id("msg").Dot("SequenceNumber").Op("=").Id("h").Dot("SequenceNumber")
						cs.Id("msg").Dot("Priority").Op("=").Id("h").Dot("Priority")
						if mm.HasSEID {
							cs.Id("msg").Dot("SEID").Op("=").Id("h").Dot("SEID")
						}
						cs.Return(jen.Id("msg"), jen.Id("msg").Dot("Decode").Call(jen.Id("payload")))
					})
				}
			})
			grp.Return(jen.Nil(), g.qualRuntime("ErrInvalidMessageType"))
		})
}
