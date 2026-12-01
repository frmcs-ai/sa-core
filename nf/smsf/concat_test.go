// Copyright (c) 2026 MakeMyTechnology. All rights reserved.

package smsf_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"testing"
	"time"

	gen "github.com/makemytechnology/mmt-studio-core/codecs/gen/sbi/nsmsf_smservice"
	"github.com/makemytechnology/mmt-studio-core/nf/smsf"
	"github.com/makemytechnology/mmt-studio-core/nf/smsf/internal/nassms"
	"github.com/makemytechnology/mmt-studio-core/nf/udsf"
	"github.com/makemytechnology/mmt-studio-core/platform/leader"
	"github.com/makemytechnology/mmt-studio-core/platform/state"
)

// TestSMSF_ConcatMT_SupervisedSequential drives a concatenated MT
// delivery (TS 23.040 §9.2.3.24.1) through the REAL smtx supervision
// (Valkey → UDSF → etcd → fake AMF → SMSF):
//
//   - DeliverMT with a 2-TPDU text sends ONLY segment 1 (RP ref 0x01)
//     and persists segment 2 in the UDSF transaction record.
//   - The UE's CP-ACK + CP-DATA(RP-ACK ref 0x01) complete segment 1's
//     transaction; the SMSF then — and only then — sends segment 2
//     (RP ref 0x02) under fresh TC1*/TR1N supervision.
//   - The UE's CP-ACK + CP-DATA(RP-ACK ref 0x02) complete the
//     sequence: transaction record tombstoned.
//   - The two delivered TPDUs carry concat IEs 1/2 and 2/2 with the
//     same reference and reassemble to the original text.
func TestSMSF_ConcatMT_SupervisedSequential(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()

	valkeyEP, downVK := startValkey(t, ctx)
	defer downVK()
	etcdEP, downEtcd := startEtcd(t, ctx)
	defer downEtcd()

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

	app, err := smsf.New(smsf.Config{
		UDSF: state.Config{
			Endpoint:        udsfEP,
			APIVersion:      "v1",
			RequestTimeout:  5 * time.Second,
			DialTimeout:     2 * time.Second,
			IdleConnTimeout: 10 * time.Second,
		},
		Etcd: leader.Config{
			Endpoints:        []string{etcdEP},
			DialTimeout:      5 * time.Second,
			SessionTTL:       5,
			OperationTimeout: 3 * time.Second,
		},
		SchedulerPrefix: "/mmt/smsf-concat-test/timers/",
		AMFEndpoint:     amf.srv.URL,
		SBIAddr:         "127.0.0.1:0",
		ProbeAddr:       "127.0.0.1:0",
		MetricsAddr:     "127.0.0.1:0",
	})
	if err != nil {
		t.Fatalf("smsf.New: %v", err)
	}
	appCtx, cancelApp := context.WithCancel(context.Background())
	appDone := make(chan error, 1)
	go func() { appDone <- app.Run(appCtx) }()
	defer func() { cancelApp(); <-appDone }()
	waitReady(t, app.ProbeAddr())

	stCli, err := state.New(state.Config{
		Endpoint:        udsfEP,
		APIVersion:      "v1",
		RequestTimeout:  5 * time.Second,
		DialTimeout:     2 * time.Second,
		IdleConnTimeout: 10 * time.Second,
	})
	if err != nil {
		t.Fatalf("state.New: %v", err)
	}
	if err := stCli.Start(ctx); err != nil {
		t.Fatalf("state client Start: %v", err)
	}

	const supi = "imsi-001010000000001"
	base := "/nsmsf-sms/v2/ue-contexts/" + supi
	activateUE(t, app.SBIAddr(), base)

	// --- DeliverMT: 200 GSM-7 chars ⇒ 153+47 segments -------------------
	text := strings.Repeat("q", 200)
	mtBody, _ := json.Marshal(map[string]any{
		"scAddress":    "+12065550100",
		"originMsisdn": "+447700900123",
		"text":         text,
	})
	mtResp, err := http.Post("http://"+app.SBIAddr()+base+"/mt-sms", "application/json", bytes.NewReader(mtBody))
	if err != nil {
		t.Fatalf("POST mt-sms: %v", err)
	}
	var mtOut struct {
		Delivered bool `json:"delivered"`
		Segments  int  `json:"segments"`
	}
	if err := json.NewDecoder(mtResp.Body).Decode(&mtOut); err != nil {
		t.Fatalf("decode MT response: %v", err)
	}
	_ = mtResp.Body.Close()
	if mtResp.StatusCode != http.StatusOK || !mtOut.Delivered || mtOut.Segments != 2 {
		t.Fatalf("DeliverMT = %d %+v, want 200 delivered segments=2", mtResp.StatusCode, mtOut)
	}

	waitPayloads := func(n int) [][]byte {
		deadline := time.Now().Add(5 * time.Second)
		for time.Now().Before(deadline) {
			if got := amf.captured(); len(got) >= n {
				return got
			}
			time.Sleep(50 * time.Millisecond)
		}
		got := amf.captured()
		t.Fatalf("AMF captured %d payloads, want ≥%d", len(got), n)
		return nil
	}

	// Only segment 1 may be in flight before its RP-ACK.
	payloads := waitPayloads(1)
	if len(payloads) != 1 {
		t.Fatalf("%d payloads before segment-1 RP-ACK, want 1 (sequential delivery)", len(payloads))
	}

	postPayload := func(recID string, payload []byte) {
		rec, _ := json.Marshal(gen.SmsRecordData{SmsRecordId: recID, SmsPayload: &payload})
		up, err := http.Post("http://"+app.SBIAddr()+base+"/sendsms", "application/json", bytes.NewReader(rec))
		if err != nil {
			t.Fatalf("POST sendsms (%s): %v", recID, err)
		}
		_ = up.Body.Close()
		if up.StatusCode != http.StatusNoContent {
			t.Fatalf("uplink %s: status %d, want 204", recID, up.StatusCode)
		}
	}

	// --- Segment 1 completes ⇒ segment 2 goes out ------------------------
	postPayload("cp-ack-1", nassms.BuildCPAck(0x08))
	postPayload("rp-ack-1", nassms.EncodeCPData(0x08, []byte{nassms.RPAckMSToNet, 0x01}))

	// Expect the downlink CP-ACK for the UE's CP-DATA and segment 2.
	payloads = waitPayloads(3)
	var seg2 []byte
	for _, p := range payloads[1:] {
		if cp, err := nassms.DecodeCP(p); err == nil && cp.MsgType == nassms.CPData {
			seg2 = p
		}
	}
	if seg2 == nil {
		t.Fatalf("segment 2 never delivered after segment-1 RP-ACK; payloads: %d", len(payloads))
	}

	// --- Segment 2 completes ⇒ transaction tombstoned --------------------
	postPayload("cp-ack-2", nassms.BuildCPAck(0x08))
	postPayload("rp-ack-2", nassms.EncodeCPData(0x08, []byte{nassms.RPAckMSToNet, 0x02}))

	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if _, err := stCli.GetRecord(ctx, "smsf", "sm-transactions", "mt:"+supi); errors.Is(err, state.ErrNotFound) {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	if _, err := stCli.GetRecord(ctx, "smsf", "sm-transactions", "mt:"+supi); !errors.Is(err, state.ErrNotFound) {
		t.Fatalf("transaction record after final RP-ACK: err = %v, want ErrNotFound (tombstoned)", err)
	}

	// --- Both segments reassemble to the original text -------------------
	decodeSegment := func(n1 []byte, wantRPRef byte, wantSeq int) string {
		cp, err := nassms.DecodeCP(n1)
		if err != nil {
			t.Fatalf("DecodeCP: %v", err)
		}
		rp, err := nassms.DecodeRP(cp.UserData)
		if err != nil {
			t.Fatalf("DecodeRP: %v", err)
		}
		if rp.Reference != wantRPRef {
			t.Fatalf("RP ref = 0x%02X, want 0x%02X", rp.Reference, wantRPRef)
		}
		tpdu := rp.UserData
		_, oaBytes := nassms.DecodeAddress(tpdu, 1)
		off := 1 + oaBytes + 2 + 7 // TP-OA + TP-PID + TP-DCS + TP-SCTS
		udl := int(tpdu[off])
		off++
		udh := tpdu[off+1 : off+1+int(tpdu[off])]
		c := nassms.ParseConcat(udh)
		if c == nil || c.Total != 2 || c.Seq != wantSeq {
			t.Fatalf("concat IE = %+v, want %d/2", c, wantSeq)
		}
		part, err := nassms.DecodeUserData("gsm7", udl, udh, tpdu[off+1+len(udh):])
		if err != nil {
			t.Fatalf("segment decode: %v", err)
		}
		return part
	}
	joined := decodeSegment(payloads[0], 0x01, 1) + decodeSegment(seg2, 0x02, 2)
	if joined != text {
		t.Fatalf("reassembled MT text differs from original (%d vs %d chars)", len(joined), len(text))
	}
}
