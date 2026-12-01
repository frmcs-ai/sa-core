// Copyright (c) 2026 MakeMyTechnology. All rights reserved.

// advisor.go — the AMF's timetable-driven pre-warm wiring.
//
// The prediction logic and its safety envelope live in
// platform/advisor; this file only decides whether to build one and
// where its timetable comes from.
//
// It sits ON TOP of the autoscaler rather than beside it. The advisor's
// only power is raising the governor's replica floor, so without a
// governor it has nothing to talk to — which is why enabling the
// advisor with autoscaling off is a configuration error rather than a
// silently inert component.
package amf

import (
	"encoding/json"
	"fmt"
	"log/slog"
	"net/http"
	"strings"
	"time"

	"github.com/makemytechnology/mmt-studio-core/platform/advisor"
	"github.com/makemytechnology/mmt-studio-core/platform/autoscale"
)

// newAdvisor builds the AMF's advisor, or (nil, nil) when no timetable
// is configured.
//
// Env:
//
//	AMF_TIMETABLE           path to a JSON movement list; unset ⇒ off
//	AMF_TIMETABLE_AREA      scope movements to this area; empty ⇒ all
//	AMF_ADVISOR_LEAD        how far ahead to pre-warm (default 8m)
//	AMF_ADVISOR_HORIZON     how much timetable past the lead (default 15m)
//	AMF_ADVISOR_INTERVAL    re-evaluation period (default 1m)
//	AMF_ADVISOR_DEVICES_PER_REPLICA
//	AMF_ADVISOR_ATTACH_WINDOW
func newAdvisor(cfg Config, as *autoscale.Controller, log *slog.Logger) (*advisor.Advisor, error) {
	if cfg.TimetablePath == "" {
		return nil, nil
	}
	if as == nil {
		// Fail fast rather than start a component that can propose to
		// nothing. Silently doing nothing is the worst outcome here: an
		// operator would see "advisor configured" and believe their
		// scheduled peaks were covered.
		return nil, fmt.Errorf(
			"amf: AMF_TIMETABLE is set but autoscaling is off — the advisor's only " +
				"action is raising the autoscaler's floor, so set AMF_AUTOSCALE=advisory")
	}

	tt, mod, err := advisor.LoadTimetableFile(cfg.TimetablePath)
	if err != nil {
		// A configured-but-unreadable timetable is a startup error. The
		// alternative — starting with no schedule — would look identical
		// to a correctly-running advisor with an empty day.
		return nil, fmt.Errorf("amf: timetable %q: %w", cfg.TimetablePath, err)
	}
	log.Info("amf: timetable loaded",
		"path", cfg.TimetablePath, "movements", tt.Len(),
		"modified", mod.Format(time.RFC3339), "area", cfg.TimetableArea)

	model := advisor.DefaultCapacityModel()
	if cfg.AdvisorDevicesPerReplica > 0 {
		model.DevicesPerReplica = cfg.AdvisorDevicesPerReplica
	}
	if cfg.AdvisorAttachWindow > 0 {
		model.AttachWindow = cfg.AdvisorAttachWindow
	}

	return advisor.New(advisor.Config{
		Target:  "amf",
		Area:    cfg.TimetableArea,
		Lead:    cfg.AdvisorLead,
		Horizon: cfg.AdvisorHorizon,
		// Interval defaults inside the advisor; nothing to add here.
		Interval: cfg.AdvisorInterval,
		Model:    model,
		Gov:      as.Governor(),
		// Pick up a revised plan without a restart. Operators change
		// timetables far more often than they redeploy a core.
		Reload: advisor.FileReloader(cfg.TimetablePath),
		// TemplateNarrator is deterministic: no model, no network call.
		// A real Narrator can be substituted later purely as an
		// operations aid — it cannot influence a proposal either way.
		Narrate: advisor.TemplateNarrator{},
		Log:     log,
	}, tt)
}

// advisorConfigFromEnv reads the advisor knobs.
func advisorConfigFromEnv(cfg *Config, get func(string, string) string) error {
	cfg.TimetablePath = get("AMF_TIMETABLE", "")
	cfg.TimetableArea = get("AMF_TIMETABLE_AREA", "")

	for _, f := range []struct {
		env string
		dst *time.Duration
	}{
		{"AMF_ADVISOR_LEAD", &cfg.AdvisorLead},
		{"AMF_ADVISOR_HORIZON", &cfg.AdvisorHorizon},
		{"AMF_ADVISOR_INTERVAL", &cfg.AdvisorInterval},
		{"AMF_ADVISOR_ATTACH_WINDOW", &cfg.AdvisorAttachWindow},
	} {
		raw := get(f.env, "")
		if raw == "" {
			continue
		}
		d, err := time.ParseDuration(raw)
		if err != nil {
			return fmt.Errorf("amf: %s: %w", f.env, err)
		}
		*f.dst = d
	}
	if raw := get("AMF_ADVISOR_DEVICES_PER_REPLICA", ""); raw != "" {
		var n int
		if _, err := fmt.Sscanf(raw, "%d", &n); err != nil {
			return fmt.Errorf("amf: AMF_ADVISOR_DEVICES_PER_REPLICA: %w", err)
		}
		cfg.AdvisorDevicesPerReplica = n
	}
	return nil
}

// advisorHandler serves the last advice on the probe listener, beside
// /saturation and /autoscale. Plain text by default for the same
// reason: the caller is usually `kubectl exec … curl`.
func advisorHandler(a *advisor.Advisor) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		last := a.Last()
		if strings.Contains(req.Header.Get("Accept"), "application/json") ||
			req.URL.Query().Get("format") == "json" {
			w.Header().Set("Content-Type", "application/json")
			enc := json.NewEncoder(w)
			enc.SetIndent("", "  ")
			_ = enc.Encode(last)
			return
		}
		var b strings.Builder
		if last.Target == "" {
			b.WriteString("no advice yet\n")
		} else {
			fmt.Fprintf(&b, "%s  advice at %s\n\n", last.Target, last.At.Format(time.RFC3339))
			fmt.Fprintf(&b, "  forecast     %s\n", last.Forecast.Summary())
			fmt.Fprintf(&b, "  floor        %d", last.GrantedFloor)
			if last.Clamped {
				fmt.Fprintf(&b, "  (CLAMPED from %d — policy bounds are below what the timetable implies)",
					last.Forecast.Replicas)
			}
			b.WriteString("\n")
			for _, m := range last.Forecast.Movements {
				fmt.Fprintf(&b, "    %-12s %-10s %5d devices  %s\n",
					m.ID, m.Area, m.Devices, m.From.Format("15:04"))
			}
			if last.Narrative != "" {
				fmt.Fprintf(&b, "\n  %s\n", last.Narrative)
			}
		}
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		_, _ = w.Write([]byte(b.String()))
	})
}
