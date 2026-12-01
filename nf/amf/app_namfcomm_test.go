// Copyright (c) 2026 MakeMyTechnology. All rights reserved.

package amf_test

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"
)

// TestAMF_N1N2Subscription_Failover exercises the Namf_Communication
// N1/N2 message subscription lifecycle (TS 29.518 §5.2.2.3.3 Subscribe,
// §5.2.2.3.4 UnSubscribe): subscribe on AMF replica 1, kill it, and
// have a SECOND replica cancel the subscription from UDSF.
func TestAMF_N1N2Subscription_Failover(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()

	valkeyEP, downVK := startValkey(t, ctx)
	defer downVK()
	udsfURL, stopUDSF := startUDSF(t, valkeyEP)
	defer stopUDSF()

	amf1, stop1 := startAMF(t, udsfURL, "amf-1")

	// Subscribe on replica 1.
	const supi = "imsi-001010000000001"
	body := []byte(`{"n1MessageClass":"SM","n1NotifyCallbackUri":"http://pcf.test/cb/n1n2"}`)
	subURL := "http://" + amf1.SBIAddr() + "/namf-comm/v1/ue-contexts/" + supi + "/n1-n2-messages/subscriptions"
	resp, err := http.Post(subURL, "application/json", bytes.NewReader(body))
	if err != nil {
		t.Fatalf("POST subscriptions: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("N1N2MessageSubscribe: status %d, want 201", resp.StatusCode)
	}
	// Sanity: the echoed body decodes.
	var echoed map[string]any
	_ = json.NewDecoder(resp.Body).Decode(&echoed)
	loc := resp.Header.Get("Location")
	if loc == "" {
		t.Fatal("N1N2MessageSubscribe: no Location header")
	}
	subID := loc[strings.LastIndex(loc, "/")+1:]

	// North-star: replica 1 dies; replica 2 cancels from UDSF.
	stop1()
	amf2, stop2 := startAMF(t, udsfURL, "amf-2")
	defer stop2()

	delURL := "http://" + amf2.SBIAddr() + "/namf-comm/v1/ue-contexts/" + supi + "/n1-n2-messages/subscriptions/" + subID
	dreq, _ := http.NewRequest(http.MethodDelete, delURL, nil)
	dresp, err := http.DefaultClient.Do(dreq)
	if err != nil {
		t.Fatalf("DELETE subscription: %v", err)
	}
	_ = dresp.Body.Close()
	if dresp.StatusCode != http.StatusNoContent {
		t.Fatalf("N1N2MessageUnSubscribe on replica 2: status %d, want 204 (subscription must come from UDSF)", dresp.StatusCode)
	}

	// Cancel again → 404.
	dreq2, _ := http.NewRequest(http.MethodDelete, delURL, nil)
	dresp2, _ := http.DefaultClient.Do(dreq2)
	_ = dresp2.Body.Close()
	if dresp2.StatusCode != http.StatusNotFound {
		t.Fatalf("N1N2MessageUnSubscribe (2nd): status %d, want 404", dresp2.StatusCode)
	}
}
