// Copyright (c) 2026 MakeMyTechnology. All rights reserved.

package nfpool

import (
	"github.com/makemytechnology/mmt-studio-core/platform/observability/saturation"
)

// Source reports how many discovered producer instances this consumer
// FAILED to reach — idle producers, against the fleet it discovered.
//
// # THE GAUGE THAT WAS MISSING
//
// The concentration this package fixes ran undetected because nothing
// in the estate compared instances-reached against instances-
// discovered. Every existing source measures a single process — heap,
// goroutines, pool queueing — and every one read healthy on all eight
// SMF pods while five did nothing at all. Seeing "3 of 8" required
// scraping cumulative process_cpu_seconds per pod and comparing by
// hand.
//
// # WHY IT COUNTS THE IDLE ONES
//
// The obvious formulation is used/discovered, and it is wrong here.
// Everywhere else in this registry HIGH utilisation is the warning, and
// Registry.Snapshot ranks sources by utilisation to pick the binding
// resource. A used/discovered gauge is healthiest at 100%, so a
// perfectly balanced consumer would report "saturated" and TAKE THE
// BINDING LABEL from whatever is genuinely constrained — poisoning the
// binding column of every row in a rung.
//
// That is not hypothetical: it is the same defect this file's sibling
// documents for gc-cpu, where a freshly rolled idle AUSF reported 29.3%
// of the GC budget and named itself the core's constraint.
//
// Counting the IDLE producers restores the normal polarity:
//
//	nf-idle-smf  used=5  capacity=8   62.5%  <- 5 of 8 producers idle
//	nf-idle-smf  used=0  capacity=8    0.0%  <- balanced
//
// High is bad, low is good, and a balanced fleet cannot steal the
// binding label from a real ceiling.
func Source(p *Pool) saturation.Source {
	return saturation.SourceFunc{
		SourceName: "nf-idle-" + lower(p.Target()),
		Fn: func() saturation.Sample {
			used, discovered := p.Stats()
			// NO TRAFFIC IS NOT CONCENTRATION.
			//
			// A consumer that made no calls at all in this window has
			// every discovered instance "idle", which reads as 100%
			// and takes the binding label. Caught live during the 1M
			// rung's REGISTRATION phase, where the AMF legitimately
			// never calls the SMF:
			//
			//   amf saturation 1.00 [saturated] binding: nf-idle-smf
			//   * nf-idle-smf  8.000  8.000  100.0%  saturated
			//
			// Eight of eight idle, and correct -- there was no PDU
			// traffic yet. But it named itself the AMF's constraint
			// during a phase it has no part in, which is the same
			// binding-column poisoning this gauge was reshaped to
			// avoid, arrived at from the other side.
			//
			// Unbounded (Capacity 0) means "no utilisation to report",
			// which the registry already understands and cannot rank.
			// A gauge with no traffic behind it should have no opinion.
			if used == 0 {
				return saturation.Sample{Capacity: 0, Unit: "instances"}
			}
			idle := discovered - used
			if idle < 0 {
				// Instances can leave the candidate set between a
				// selection and this read; never report a negative.
				idle = 0
			}
			return saturation.Sample{
				Used:     float64(idle),
				Capacity: float64(discovered),
				Unit:     "instances",
			}
		},
	}
}

func lower(s string) string {
	b := []byte(s)
	for i := range b {
		if b[i] >= 'A' && b[i] <= 'Z' {
			b[i] += 'a' - 'A'
		}
	}
	return string(b)
}
