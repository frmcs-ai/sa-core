// Copyright (c) 2026 MakeMyTechnology. All rights reserved.

package amf

import (
	"fmt"
	"log/slog"
	"time"

	"github.com/makemytechnology/mmt-studio-core/nf/amf/internal/congestion"
	"github.com/makemytechnology/mmt-studio-core/nf/amf/internal/ngap"
	"github.com/makemytechnology/mmt-studio-core/platform/observability/saturation"
)

// satReporter adapts the NF's saturation Registry to the governor's
// Reporter. It hands over exactly the two numbers the loop needs — the
// worst utilisation across bounded sources, and which source produced
// it — so the level the AMF sheds on and the number the operator's
// /saturation report binds on are the same number by construction.
type satReporter struct{ reg *saturation.Registry }

func (s satReporter) Saturation() (float64, string) {
	rep := s.reg.Snapshot()
	return rep.Saturation, rep.Binding
}

// newCongestionControl wires 5GMM congestion control (TS 24.501
// §5.3.10): the admission call site in the NGAP layer, and the loop
// that sets its level from the NF's own saturation surfaces.
//
// Returns (nil, nil) when disabled, which is the default. This sheds
// live subscriber traffic, so it is opt-in per deployment rather than
// on by default — and it is one env var, because the moment it is
// wanted is during an incident.
//
// AMF_CONGESTION_CONTROL — "off" (default) | "on".
func newCongestionControl(
	cfg Config,
	reg *saturation.Registry,
	srv *ngap.Server,
	log *slog.Logger,
) (*congestion.Governor, error) {
	switch cfg.CongestionControl {
	case "", "off":
		return nil, nil
	case "on":
	default:
		return nil, fmt.Errorf("amf: AMF_CONGESTION_CONTROL must be off|on, got %q",
			cfg.CongestionControl)
	}

	ctl := congestion.New()
	srv.SetAdmission(&ngap.Admission{
		Decide: ctl.ShouldReject,
		Encode: encodeCongestionReject,
	})

	// The level is also worth reporting: an operator reading
	// /saturation during an incident needs to know whether the low
	// number in front of them is headroom or is the shedding working.
	// Unbounded (Capacity 0) so it never becomes the binding source —
	// it is a consequence of saturation, not a resource.
	reg.AddFunc("congestion-level", func() saturation.Sample {
		return saturation.Sample{
			Used: float64(ctl.Level()),
			Unit: "level(0=none,1=light,2=heavy)",
		}
	})

	gov := congestion.NewGovernor(satReporter{reg: reg}, ctl,
		congestion.GovernorOptions{Interval: cfg.CongestionInterval}, log)
	log.Info("amf: 5GMM congestion control armed (TS 24.501 §5.3.10)")
	return gov, nil
}

// congestionConfigFromEnv reads the congestion knobs.
func congestionConfigFromEnv(cfg *Config, get func(string, string) string) error {
	cfg.CongestionControl = get("AMF_CONGESTION_CONTROL", "off")
	cfg.TimerSubstrate = get("AMF_TIMER_SUBSTRATE", "etcd")
	cfg.TimerOwnership = get("AMF_TIMER_OWNERSHIP", "local")
	cfg.InstanceID = get("POD_NAME", "")
	if cfg.InstanceID == "" {
		cfg.InstanceID = get("HOSTNAME", "")
	}
	if raw := get("AMF_CONGESTION_INTERVAL", ""); raw != "" {
		d, err := time.ParseDuration(raw)
		if err != nil {
			return fmt.Errorf("amf: AMF_CONGESTION_INTERVAL: %w", err)
		}
		cfg.CongestionInterval = d
	}
	return nil
}
