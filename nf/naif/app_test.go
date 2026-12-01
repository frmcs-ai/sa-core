// Copyright (c) 2026 MakeMyTechnology. All rights reserved.

package naif_test

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"testing"
	"time"

	"github.com/testcontainers/testcontainers-go"
	"github.com/testcontainers/testcontainers-go/wait"

	"github.com/makemytechnology/mmt-studio-core/nf/naif"
	"github.com/makemytechnology/mmt-studio-core/nf/udsf"
	"github.com/makemytechnology/mmt-studio-core/platform/ai"
)

func startValkey(t *testing.T, ctx context.Context) (string, func()) {
	t.Helper()
	req := testcontainers.ContainerRequest{
		Image:        "valkey/valkey:7-alpine",
		ExposedPorts: []string{"6379/tcp"},
		WaitingFor:   wait.ForLog("Ready to accept connections").WithStartupTimeout(60 * time.Second),
	}
	c, err := testcontainers.GenericContainer(ctx, testcontainers.GenericContainerRequest{
		ContainerRequest: req,
		Started:          true,
	})
	if err != nil {
		t.Skipf("skip: cannot start valkey: %v", err)
	}
	host, _ := c.Host(ctx)
	port, _ := c.MappedPort(ctx, "6379")
	return host + ":" + port.Port(), func() { _ = testcontainers.TerminateContainer(c) }
}

func waitReady(t *testing.T, probeAddr string) {
	t.Helper()
	deadline := time.Now().Add(30 * time.Second)
	for time.Now().Before(deadline) {
		resp, err := http.Get("http://" + probeAddr + "/readyz")
		if err == nil {
			_ = resp.Body.Close()
			if resp.StatusCode == http.StatusOK {
				return
			}
		}
		time.Sleep(100 * time.Millisecond)
	}
	t.Fatal("probe never became ready")
}

func startNAIF(t *testing.T, udsfEP string) (*naif.App, func()) {
	t.Helper()
	app, err := naif.NewWithDeps(udsfEP, "127.0.0.1:0", "127.0.0.1:0", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("naif.NewWithDeps: %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- app.Run(ctx) }()
	waitReady(t, app.ProbeAddr())
	return app, func() { cancel(); <-done }
}

func postJSON(t *testing.T, url string, body any) *http.Response {
	t.Helper()
	raw, _ := json.Marshal(body)
	resp, err := http.Post(url, "application/json", bytes.NewReader(raw))
	if err != nil {
		t.Fatalf("POST %s: %v", url, err)
	}
	return resp
}

// TestNAIF_AIPlane_Failover stands up Valkey → UDSF → NAIF and
// exercises the forward-looking AI plane (model registry + inference +
// closed-loop MAPE-K control), proving it is stateless:
//
//   - A model is registered on replica A.
//   - The north-star sub-test: replica A dies; a SECOND replica serves
//     the model catalogue, runs inference, and runs a closed-loop
//     control iteration — all from the UDSF-backed registry/knowledge,
//     never pod-local state.
//   - Deregister on B; the model is then 404.
func TestNAIF_AIPlane_Failover(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()

	valkeyEP, downVK := startValkey(t, ctx)
	defer downVK()

	udsfApp, err := udsf.NewWithValkey(valkeyEP, "127.0.0.1:0", "127.0.0.1:0", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("udsf.NewWithValkey: %v", err)
	}
	udsfCtx, cancelUDSF := context.WithCancel(context.Background())
	udsfDone := make(chan error, 1)
	go func() { udsfDone <- udsfApp.Run(udsfCtx) }()
	defer func() { cancelUDSF(); <-udsfDone }()
	waitReady(t, udsfApp.ProbeAddr())
	udsfEP := "http://" + udsfApp.SBIAddr()

	naifA, stopA := startNAIF(t, udsfEP)

	// --- Register a model on replica A ---------------------------------
	model := ai.Model{
		ID: "nfload-predictor", Name: "NF load predictor", Version: "2",
		Task: "NF_LOAD", Framework: "onnx", ArtifactURI: "s3://models/nfload/2",
		Status: ai.StatusReady,
	}
	resp := postJSON(t, "http://"+naifA.SBIAddr()+"/nnaif-ai/v1/models", model)
	if resp.StatusCode != http.StatusCreated {
		_ = resp.Body.Close()
		t.Fatalf("RegisterModel: status %d, want 201", resp.StatusCode)
	}
	_ = resp.Body.Close()

	// --- North-star: replica A dies; replica B serves the AI plane -----
	stopA()
	naifB, stopB := startNAIF(t, udsfEP)
	defer stopB()
	base := "http://" + naifB.SBIAddr() + "/nnaif-ai/v1"

	// Catalogue (from UDSF).
	getResp, err := http.Get(base + "/models/nfload-predictor")
	if err != nil {
		t.Fatalf("GetModel: %v", err)
	}
	if getResp.StatusCode != http.StatusOK {
		_ = getResp.Body.Close()
		t.Fatalf("GetModel on replica B: status %d, want 200 (registry must come from UDSF)", getResp.StatusCode)
	}
	_ = getResp.Body.Close()

	listResp, err := http.Get(base + "/models")
	if err != nil {
		t.Fatalf("ListModels: %v", err)
	}
	var models []ai.Model
	_ = json.NewDecoder(listResp.Body).Decode(&models)
	_ = listResp.Body.Close()
	if len(models) != 1 || models[0].ID != "nfload-predictor" {
		t.Fatalf("ListModels on replica B: got %+v, want the registered model from UDSF", models)
	}

	// Inference (stateless, on replica B).
	infResp := postJSON(t, base+"/inference", map[string]any{
		"modelId":  "nfload-predictor",
		"features": map[string]float64{"load": 0.92, "sessions": 1500},
	})
	if infResp.StatusCode != http.StatusOK {
		_ = infResp.Body.Close()
		t.Fatalf("Infer on replica B: status %d, want 200", infResp.StatusCode)
	}
	var out ai.Output
	_ = json.NewDecoder(infResp.Body).Decode(&out)
	_ = infResp.Body.Close()
	if out.ModelID != "nfload-predictor" || out.Score < 0 || out.Score > 1 {
		t.Fatalf("inference output invalid: %+v", out)
	}

	// Closed-loop control (MAPE-K, on replica B).
	ctlResp := postJSON(t, base+"/control", map[string]any{
		"target":   "slice-1",
		"task":     "NF_LOAD",
		"features": map[string]float64{"load": 0.92},
	})
	if ctlResp.StatusCode != http.StatusOK {
		_ = ctlResp.Body.Close()
		t.Fatalf("Control on replica B: status %d, want 200", ctlResp.StatusCode)
	}
	var dec ai.Decision
	_ = json.NewDecoder(ctlResp.Body).Decode(&dec)
	_ = ctlResp.Body.Close()
	if dec.Target != "slice-1" || (dec.Action != "SCALE_OUT" && dec.Action != "HOLD") {
		t.Fatalf("closed-loop decision invalid: %+v", dec)
	}
	if dec.ModelID != "nfload-predictor" {
		t.Fatalf("closed loop selected model %q, want the registered one", dec.ModelID)
	}

	// --- Deregister on B; model then 404 -------------------------------
	dreq, _ := http.NewRequest(http.MethodDelete, base+"/models/nfload-predictor", nil)
	dresp, err := http.DefaultClient.Do(dreq)
	if err != nil {
		t.Fatalf("Deregister: %v", err)
	}
	_ = dresp.Body.Close()
	if dresp.StatusCode != http.StatusNoContent {
		t.Fatalf("Deregister: status %d, want 204", dresp.StatusCode)
	}
	g2, _ := http.Get(base + "/models/nfload-predictor")
	if g2.StatusCode != http.StatusNotFound {
		_ = g2.Body.Close()
		t.Fatalf("GetModel after deregister: status %d, want 404", g2.StatusCode)
	}
	_ = g2.Body.Close()
}
