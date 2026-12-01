// Copyright (c) 2026 MakeMyTechnology. All rights reserved.

package gmlc_test

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/testcontainers/testcontainers-go"
	"github.com/testcontainers/testcontainers-go/wait"

	gen "github.com/makemytechnology/mmt-studio-core/codecs/gen/sbi/ngmlc_location"
	"github.com/makemytechnology/mmt-studio-core/nf/gmlc"
	"github.com/makemytechnology/mmt-studio-core/nf/udsf"
)

func startValkey(t *testing.T, ctx context.Context) (string, func()) {
	t.Helper()
	req := testcontainers.ContainerRequest{
		Image:        "valkey/valkey:7-alpine",
		ExposedPorts: []string{"6379/tcp"},
		WaitingFor:   wait.ForLog("Ready to accept connections").WithStartupTimeout(60 * time.Second),
	}
	c, err := testcontainers.GenericContainer(ctx, testcontainers.GenericContainerRequest{
		ContainerRequest: req, Started: true,
	})
	if err != nil {
		t.Skipf("skip: cannot start valkey: %v", err)
	}
	host, _ := c.Host(ctx)
	port, _ := c.MappedPort(ctx, "6379")
	return host + ":" + port.Port(), func() { _ = testcontainers.TerminateContainer(c) }
}

func startGMLCUDSF(t *testing.T, udsfEP string) (*gmlc.App, func()) {
	t.Helper()
	app, err := gmlc.NewWithDepsUDSF(udsfEP, "127.0.0.1:0", "127.0.0.1:0", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("gmlc.NewWithDepsUDSF: %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- app.Run(ctx) }()
	waitReady(t, app.ProbeAddr())
	return app, func() { cancel(); <-done }
}

// TestGMLC_DeferredLocationSubscription_Failover exercises the deferred-
// location update subscription (TS 29.515 §5.2.2.7 Subscribe / §5.2.2.8
// Unsubscribe): subscribe on replica A, kill A, and have a SECOND
// replica cancel the subscription from UDSF.
func TestGMLC_DeferredLocationSubscription_Failover(t *testing.T) {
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

	gmlcA, stopA := startGMLCUDSF(t, udsfEP)

	// Subscribe on replica A.
	supi := "imsi-001010000000001"
	sub := gen.LocUpdateSubs{
		NfInstanceId: uuid.New(),
		NotifUri:     "http://nef.test/callbacks/loc",
		Supi:         &supi,
	}
	raw, _ := json.Marshal(sub)
	resp, err := http.Post("http://"+gmlcA.SBIAddr()+"/ngmlc-loc/v1/loc-update-subs",
		"application/json", bytes.NewReader(raw))
	if err != nil {
		t.Fatalf("POST loc-update-subs: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("Subscribe: status %d, want 201", resp.StatusCode)
	}
	loc := resp.Header.Get("Location")
	subID := loc[strings.LastIndex(loc, "/")+1:]

	// North-star: replica A dies; replica B cancels from UDSF.
	stopA()
	gmlcB, stopB := startGMLCUDSF(t, udsfEP)
	defer stopB()

	delURL := "http://" + gmlcB.SBIAddr() + "/ngmlc-loc/v1/loc-update-subs/" + subID
	dreq, _ := http.NewRequest(http.MethodDelete, delURL, nil)
	dresp, err := http.DefaultClient.Do(dreq)
	if err != nil {
		t.Fatalf("DELETE loc-update-subs: %v", err)
	}
	_ = dresp.Body.Close()
	if dresp.StatusCode != http.StatusNoContent {
		t.Fatalf("Unsubscribe on replica B: status %d, want 204 (subscription must come from UDSF)", dresp.StatusCode)
	}

	// Cancel again → 404.
	dreq2, _ := http.NewRequest(http.MethodDelete, delURL, nil)
	dresp2, _ := http.DefaultClient.Do(dreq2)
	_ = dresp2.Body.Close()
	if dresp2.StatusCode != http.StatusNotFound {
		t.Fatalf("Unsubscribe (2nd): status %d, want 404", dresp2.StatusCode)
	}
}
