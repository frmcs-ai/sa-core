// Copyright (c) 2026 MakeMyTechnology. All rights reserved.

// narrator.go — the optional language-model seam.
//
// Everything here produces PROSE for a human. Nothing here returns a
// number the system acts on. The interface deliberately has no way to
// express a replica count, a threshold or a policy change: it returns
// a string, and the caller only stores it.
//
// That is not a limitation to be lifted later. It is the boundary that
// lets an operator run timetable pre-warming in a core network without
// also accepting a language model into the control path — and it is
// the same propose/dispose split the railway agents use, where a
// deterministic kernel holds the veto.
package advisor

import (
	"context"
	"fmt"
	"strings"
)

// Brief is the read-only context a Narrator is given.
type Brief struct {
	Target       string
	At           interface{ String() string }
	Forecast     Forecast
	GrantedFloor int
	Clamped      bool

	// Refusals summarises what the autoscaler declined recently, which
	// is the most diagnostic input available: repeated refusals mean
	// load wants capacity that replicas cannot supply.
	Refusals []RefusalSummary
}

// RefusalSummary is one binding resource's refusal count.
type RefusalSummary struct {
	Binding string
	Count   int
	Hard    bool
	Why     string
	Suggest string
}

// Narrator turns a Brief into prose.
//
// Implementations may call a language model. They MUST NOT be relied
// on for correctness, must tolerate cancellation, and must not block
// longer than the caller's context allows — the advisor treats any
// failure as "no narrative" and carries on.
type Narrator interface {
	Explain(ctx context.Context, b Brief) (string, error)
}

// TemplateNarrator is the deterministic default: no model, no network
// call, no dependency. It produces the same explanation an LLM would be
// asked to produce, which is a useful baseline — if the model's output
// is not clearly better than this, it is not earning its place.
type TemplateNarrator struct{}

func (TemplateNarrator) Explain(_ context.Context, b Brief) (string, error) {
	var sb strings.Builder

	if b.Forecast.PeakDevices == 0 {
		sb.WriteString("No scheduled movements in the lead window, so no pre-warm is proposed. ")
		sb.WriteString("The reactive autoscaler still covers unscheduled load.")
		return sb.String(), nil
	}

	fmt.Fprintf(&sb,
		"The timetable shows %d devices arriving in %s across %d movement(s), peaking at %s. ",
		b.Forecast.PeakDevices, b.Target, len(b.Forecast.Movements),
		b.Forecast.From.Format("15:04"))

	switch b.Forecast.Driver {
	case "burst":
		fmt.Fprintf(&sb,
			"The binding term is the ATTACH BURST — about %.0f registrations/s — not the steady context count, "+
				"so the floor is set by how fast devices arrive rather than how many. ",
			b.Forecast.AttachRate)
	default:
		sb.WriteString("The binding term is the steady context count rather than the attach burst. ")
	}

	if b.Clamped {
		fmt.Fprintf(&sb,
			"The forecast asked for %d replicas but policy granted %d. That gap is a PLANNING signal: "+
				"the schedule implies more capacity than the configured bounds allow, so either raise the ceiling "+
				"or add another set before this movement recurs. ",
			b.Forecast.Replicas, b.GrantedFloor)
	} else if b.GrantedFloor > 0 {
		fmt.Fprintf(&sb, "A floor of %d replicas has been proposed and accepted. ", b.GrantedFloor)
	}

	if len(b.Refusals) > 0 {
		sb.WriteString("Note also that the autoscaler has been refusing actions: ")
		for i, r := range b.Refusals {
			if i > 0 {
				sb.WriteString("; ")
			}
			fmt.Fprintf(&sb, "%s x%d (%s)", r.Binding, r.Count, r.Why)
			if r.Suggest != "" {
				fmt.Fprintf(&sb, " — %s", r.Suggest)
			}
		}
		sb.WriteString(". Adding replicas will not resolve those.")
	}
	return sb.String(), nil
}
