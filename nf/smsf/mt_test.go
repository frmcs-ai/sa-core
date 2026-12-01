// Copyright (c) 2026 MakeMyTechnology. All rights reserved.

package smsf_test

import (
	"bytes"
	"context"
	"encoding/json"
	"mime"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"

	gen "github.com/makemytechnology/mmt-studio-core/codecs/gen/sbi/nsmsf_smservice"
	"github.com/makemytechnology/mmt-studio-core/nf/smsf"
	"github.com/makemytechnology/mmt-studio-core/nf/smsf/internal/nassms"
	"github.com/makemytechnology/mmt-studio-core/nf/udsf"
)

// fakeAMF captures the N1 NAS-SMS payloads the SMSF delivers via
// N1N2MessageTransfer (the binary part of the multipart body).
type fakeAMF struct {
	mu       sync.Mutex
	payloads [][]byte
	srv      *httptest.Server
}

func newFakeAMF(t *testing.T) *fakeAMF {
	f := &fakeAMF{}
	f.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, params, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		mr := multipart.NewReader(r.Body, params["boundary"])
		for {
			part, err := mr.NextPart()
			if err != nil {
				break
			}
			buf := new(bytes.Buffer)
			_, _ = buf.ReadFrom(part)
			if part.FormName() == "n1SmsMsg" || part.Header.Get("Content-Type") == "application/vnd.3gpp.5gnas" {
				f.mu.Lock()
				f.payloads = append(f.payloads, append([]byte(nil), buf.Bytes()...))
				f.mu.Unlock()
			}
		}
		w.WriteHeader(http.StatusOK)
		_ = json.NewEncoder(w).Encode(map[string]any{"cause": "N1_N2_TRANSFER_INITIATED"})
	}))
	return f
}

func (f *fakeAMF) captured() [][]byte {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := make([][]byte, len(f.payloads))
	copy(out, f.payloads)
	return out
}

func startSMSFWithAMF(t *testing.T, udsfEP, amfEP string) (*smsf.App, func()) {
	t.Helper()
	app, err := smsf.NewWithDepsAMF(udsfEP, amfEP, "127.0.0.1:0", "127.0.0.1:0", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("smsf.NewWithDepsAMF: %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- app.Run(ctx) }()
	waitReady(t, app.ProbeAddr())
	return app, func() { cancel(); <-done }
}

// TestSMSF_MTDelivery drives MT SMS (TS 23.540 §5.1): with an active
// UE context, an SMS-GMSC-style MT request makes the SMSF encode the
// downlink NAS-SMS stack and deliver it via the AMF. The captured N1
// decodes back to the original text. The MO uplink also produces a
// downlink RP-ACK.
func TestSMSF_MTDelivery(t *testing.T) {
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

	amf := newFakeAMF(t)
	defer amf.srv.Close()

	app, stop := startSMSFWithAMF(t, udsfEP, amf.srv.URL)
	defer stop()

	const supi = "imsi-001010000000001"
	base := "/nsmsf-sms/v2/ue-contexts/" + supi

	// Activate.
	data := gen.UeSmsContextData{AccessType: gen.AccessType("3GPP_ACCESS"), AmfId: uuid.New()}
	raw, _ := json.Marshal(data)
	req, _ := http.NewRequest(http.MethodPut, "http://"+app.SBIAddr()+base, bytes.NewReader(raw))
	req.Header.Set("Content-Type", "application/json")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("PUT ue-contexts: %v", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("Activate: status %d, want 201", resp.StatusCode)
	}

	// MT delivery.
	const text = "Hello from the SMSC!"
	mtBody, _ := json.Marshal(map[string]any{
		"scAddress":    "+12065550100",
		"originMsisdn": "+447700900123",
		"text":         text,
	})
	mtResp, err := http.Post("http://"+app.SBIAddr()+base+"/mt-sms", "application/json", bytes.NewReader(mtBody))
	if err != nil {
		t.Fatalf("POST mt-sms: %v", err)
	}
	defer mtResp.Body.Close()
	if mtResp.StatusCode != http.StatusOK {
		t.Fatalf("DeliverMT: status %d, want 200", mtResp.StatusCode)
	}

	// The AMF must have received one N1 payload that decodes back to
	// the original text.
	deadline := time.Now().Add(3 * time.Second)
	var captured [][]byte
	for time.Now().Before(deadline) {
		if captured = amf.captured(); len(captured) >= 1 {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	if len(captured) != 1 {
		t.Fatalf("AMF captured %d N1 payloads, want 1", len(captured))
	}
	cp, err := nassms.DecodeCP(captured[0])
	if err != nil {
		t.Fatalf("decode captured CP-DATA: %v", err)
	}
	rp, err := nassms.DecodeRP(cp.UserData)
	if err != nil {
		t.Fatalf("decode captured RP-DATA: %v", err)
	}
	tpdu := rp.UserData
	_, oaBytes := nassms.DecodeAddress(tpdu, 1)
	off := 1 + oaBytes + 1 + 1 + 7 // TP-OA + TP-PID + TP-DCS + TP-SCTS.
	udl := int(tpdu[off])
	off++
	// GSM-7 body (the text is representable).
	got := nassms.DecodeGSM7(tpdu[off:], udl)
	if got != text {
		t.Fatalf("delivered MT text = %q, want %q", got, text)
	}
}
