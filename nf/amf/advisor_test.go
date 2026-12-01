// Copyright (c) 2026 MakeMyTechnology. All rights reserved.

package amf

import (
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/makemytechnology/mmt-studio-core/platform/advisor"
	"github.com/makemytechnology/mmt-studio-core/platform/autoscale"
	"github.com/makemytechnology/mmt-studio-core/platform/observability/metrics"
	"github.com/makemytechnology/mmt-studio-core/platform/observability/saturation"
)

func writeTimetable(t *testing.T, body string) string {
	t.Helper()
	dir := t.TempDir()
	path := filepath.Join(dir, "timetable.json")
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatalf("write timetable: %v", err)
	}
	return path
}

// sampleTimetable places a movement inside the default 8m lead window.
func sampleTimetable(t *testing.T) string {
	t.Helper()
	from := time.Now().Add(10 * time.Minute).UTC().Format(time.RFC3339)
	until := time.Now().Add(35 * time.Minute).UTC().Format(time.RFC3339)
	return writeTimetable(t, `[{"id":"IC101","area":"western","devices":24000,
	  "from":"`+from+`","until":"`+until+`"}]`)
}

func testAutoscaler(t *testing.T) *autoscale.Controller {
	t.Helper()
	c, err := autoscale.New(autoscale.Config{
		Policy: autoscale.AMFPolicy(3, 12),
		Mode:   autoscale.ModeAdvisory,
		Sat:    saturation.New("amf"),
		Act:    autoscale.AdvisoryActuator{Current: func(string) int { return 3 }},
		Report: autoscale.NewReporter(metrics.New(), quietLog()),
		Log:    quietLog(),
	})
	if err != nil {
		t.Fatalf("autoscale.New: %v", err)
	}
	return c
}

func TestNewAdvisorOffWithoutTimetable(t *testing.T) {
	a, err := newAdvisor(Config{}, testAutoscaler(t), quietLog())
	if err != nil {
		t.Fatalf("err = %v, want nil", err)
	}
	if a != nil {
		t.Fatal("advisor built with no timetable configured")
	}
}

// A timetable with autoscaling off must fail LOUDLY: the advisor's only
// action is raising the governor's floor, so with no governor it would
// be silently inert while looking configured.
func TestAdvisorRequiresAutoscaler(t *testing.T) {
	_, err := newAdvisor(Config{TimetablePath: sampleTimetable(t)}, nil, quietLog())
	if err == nil {
		t.Fatal("advisor accepted a nil autoscaler")
	}
	if !strings.Contains(err.Error(), "AMF_AUTOSCALE") {
		t.Errorf("error does not say how to fix it: %v", err)
	}
}

// A configured-but-unreadable timetable is a startup error, not a
// silent fallback: an empty schedule looks identical to a working
// advisor on a quiet day.
func TestAdvisorFailsOnUnreadableTimetable(t *testing.T) {
	if _, err := newAdvisor(Config{TimetablePath: "/nonexistent/timetable.json"},
		testAutoscaler(t), quietLog()); err == nil {
		t.Fatal("missing timetable accepted")
	}
	bad := writeTimetable(t, `{"not":"an array"}`)
	if _, err := newAdvisor(Config{TimetablePath: bad}, testAutoscaler(t), quietLog()); err == nil {
		t.Fatal("malformed timetable accepted")
	}
}

// End to end through the AMF wiring: a scheduled peak raises the
// governor's floor, and the governor then scales up on it with no
// saturation evidence.
func TestAdvisorRaisesGovernorFloorEndToEnd(t *testing.T) {
	as := testAutoscaler(t)
	a, err := newAdvisor(Config{
		TimetablePath: sampleTimetable(t), TimetableArea: "western",
	}, as, quietLog())
	if err != nil {
		t.Fatalf("newAdvisor: %v", err)
	}
	if a == nil {
		t.Fatal("no advisor built")
	}

	now := time.Now()
	adv := a.Tick(t.Context(), now)
	if adv.GrantedFloor <= 3 {
		t.Fatalf("floor = %d, want a raise above the policy min (%s)",
			adv.GrantedFloor, adv.Forecast.Summary())
	}

	g := as.Governor()
	g.Observe(saturation.Report{Saturation: 0.02, Binding: "nas-dispatch"}, now)
	d := g.Evaluate(3, now)
	if d.Direction != autoscale.DirUp {
		t.Fatalf("governor did not pre-warm: %s (%s)", d.Direction, d.Reason)
	}
	if !strings.Contains(d.Reason, "timetable") {
		t.Errorf("decision does not attribute the timetable: %q", d.Reason)
	}
}

// A revised plan must be picked up without a restart — operators change
// timetables far more often than they redeploy a core.
func TestAdvisorReloadsRevisedTimetable(t *testing.T) {
	path := writeTimetable(t, `[]`)
	// An empty array is a valid timetable with no movements.
	as := testAutoscaler(t)
	a, err := newAdvisor(Config{TimetablePath: path}, as, quietLog())
	if err != nil {
		t.Fatalf("newAdvisor: %v", err)
	}
	now := time.Now()
	if adv := a.Tick(t.Context(), now); adv.Forecast.PeakDevices != 0 {
		t.Fatalf("empty timetable forecast %d devices", adv.Forecast.PeakDevices)
	}

	// Revise it. FileReloader keys on mtime, so make sure it advances.
	from := now.Add(10 * time.Minute).UTC().Format(time.RFC3339)
	until := now.Add(35 * time.Minute).UTC().Format(time.RFC3339)
	if err := os.WriteFile(path, []byte(`[{"id":"EXTRA","area":"western","devices":24000,
	  "from":"`+from+`","until":"`+until+`"}]`), 0o600); err != nil {
		t.Fatalf("rewrite: %v", err)
	}
	future := time.Now().Add(2 * time.Second)
	if err := os.Chtimes(path, future, future); err != nil {
		t.Fatalf("chtimes: %v", err)
	}

	adv := a.Tick(t.Context(), now)
	if adv.Forecast.PeakDevices != 24000 {
		t.Fatalf("revised timetable not picked up: peak = %d", adv.Forecast.PeakDevices)
	}
}

func TestAdvisorConfigFromEnv(t *testing.T) {
	env := map[string]string{
		"AMF_TIMETABLE":                   "/etc/mmt/timetable.json",
		"AMF_TIMETABLE_AREA":              "western",
		"AMF_ADVISOR_LEAD":                "12m",
		"AMF_ADVISOR_ATTACH_WINDOW":       "45s",
		"AMF_ADVISOR_DEVICES_PER_REPLICA": "50000",
	}
	get := func(k, def string) string {
		if v, ok := env[k]; ok {
			return v
		}
		return def
	}
	var cfg Config
	if err := advisorConfigFromEnv(&cfg, get); err != nil {
		t.Fatalf("parse: %v", err)
	}
	if cfg.TimetablePath != "/etc/mmt/timetable.json" || cfg.TimetableArea != "western" {
		t.Errorf("path/area = %q/%q", cfg.TimetablePath, cfg.TimetableArea)
	}
	if cfg.AdvisorLead != 12*time.Minute || cfg.AdvisorAttachWindow != 45*time.Second {
		t.Errorf("durations = %v / %v", cfg.AdvisorLead, cfg.AdvisorAttachWindow)
	}
	if cfg.AdvisorDevicesPerReplica != 50000 {
		t.Errorf("devices per replica = %d", cfg.AdvisorDevicesPerReplica)
	}

	env["AMF_ADVISOR_LEAD"] = "not-a-duration"
	if err := advisorConfigFromEnv(&cfg, get); err == nil {
		t.Error("malformed duration accepted")
	}
}

func TestAdvisorHandlerRendersAdvice(t *testing.T) {
	as := testAutoscaler(t)
	a, err := newAdvisor(Config{TimetablePath: sampleTimetable(t)}, as, quietLog())
	if err != nil {
		t.Fatalf("newAdvisor: %v", err)
	}
	a.Tick(t.Context(), time.Now())
	h := advisorHandler(a)

	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/advisor", nil))
	body := rec.Body.String()
	for _, want := range []string{"IC101", "forecast", "floor", "timetable"} {
		if !strings.Contains(body, want) {
			t.Errorf("text view missing %q:\n%s", want, body)
		}
	}

	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/advisor?format=json", nil))
	if ct := rec.Header().Get("Content-Type"); ct != "application/json" {
		t.Fatalf("content-type = %q", ct)
	}
	if !strings.Contains(rec.Body.String(), `"grantedFloor"`) {
		t.Fatalf("json missing grantedFloor:\n%s", rec.Body.String())
	}
}

// Guard the doc'd default: the sample timetable in deploy/ must parse.
func TestSampleTimetableParses(t *testing.T) {
	f, err := os.Open(filepath.Join("..", "..", "deploy", "k8s", "base", "amf", "timetable-sample.json"))
	if err != nil {
		t.Skipf("sample not present: %v", err)
	}
	defer f.Close()
	tt, err := advisor.LoadTimetable(f)
	if err != nil {
		t.Fatalf("sample timetable does not parse: %v", err)
	}
	if tt.Len() == 0 {
		t.Error("sample timetable has no movements")
	}
}
