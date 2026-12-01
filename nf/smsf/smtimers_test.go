// Copyright (c) 2026 MakeMyTechnology. All rights reserved.

package smsf_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/testcontainers/testcontainers-go"
	"github.com/testcontainers/testcontainers-go/wait"

	gen "github.com/makemytechnology/mmt-studio-core/codecs/gen/sbi/nsmsf_smservice"
	"github.com/makemytechnology/mmt-studio-core/nf/smsf"
	"github.com/makemytechnology/mmt-studio-core/nf/smsf/internal/nassms"
	"github.com/makemytechnology/mmt-studio-core/nf/udsf"
	"github.com/makemytechnology/mmt-studio-core/platform/leader"
	"github.com/makemytechnology/mmt-studio-core/platform/state"
)

func startEtcd(t *testing.T, ctx context.Context) (string, func()) {
	t.Helper()
	req := testcontainers.ContainerRequest{
		// gcr.io/etcd-development is the upstream-published etcd
		// dev image (same as nf/amf/app_5gaka_test.go).
		Image:        "gcr.io/etcd-development/etcd:v3.5.16",
		ExposedPorts: []string{"2379/tcp"},
		Cmd: []string{
			"/usr/local/bin/etcd",
			"--listen-client-urls=http://0.0.0.0:2379",
			"--advertise-client-urls=http://0.0.0.0:2379",
		},
		WaitingFor: wait.ForLog("ready to serve client requests").WithStartupTimeout(60 * time.Second),
	}
	c, err := testcontainers.GenericContainer(ctx, testcontainers.GenericContainerRequest{
		ContainerRequest: req, Started: true,
	})
	if err != nil {
		t.Skipf("skip: cannot start etcd (Docker?): %v", err)
	}
	host, _ := c.Host(ctx)
	port, _ := c.MappedPort(ctx, "2379")
	return host + ":" + port.Port(), func() { _ = testcontainers.TerminateContainer(c) }
}

// txRecord mirrors the persisted smtx.TxCtx fields the test asserts.
type txRecord struct {
	CPState   string `json:"cpState"`
	RPState   string `json:"rpState"`
	CPRetrans int    `json:"cpRetrans"`
}

// TestSMSF_SMTimers_MTSupervision drives the network-side TS 24.011
// supervision end to end: Valkey → UDSF → etcd → SMSF (scheduler
// wired) → fake AMF.
//
//   - DeliverMT arms TC1* + TR1N and persists the transaction in UDSF
//     (SMC-5G Wait for CP-ACK, TS 24.011 §5.3.2.2; SMR Wait for
//     RP-ACK, TS 24.011 §6.2.2.2).
//   - With no CP-ACK, the etcd scheduler fires TC1* and the SMSF
//     retransmits the pending CP-DATA (a second identical N1 payload
//     reaches the AMF) — TS 24.011 §5.3.2.2.
//   - The UE's CP-ACK moves the SMC-5G to Wait for CP DATA and stops
//     the CP retransmission.
//   - The UE's CP-DATA(RP-ACK) completes the transaction: record
//     tombstoned, CP-ACK sent downlink (TS 24.011 §6.3.1 case a).
func TestSMSF_SMTimers_MTSupervision(t *testing.T) {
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
		SchedulerPrefix: "/mmt/smsf-test/timers/",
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

	// A read-only state client to observe the persisted transaction.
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
	const txKey = "mt:" + supi // smtx.KeyFor(smtx.DirectionMT, supi)
	base := "/nsmsf-sms/v2/ue-contexts/" + supi

	getTx := func() (txRecord, error) {
		var tx txRecord
		rec, err := stCli.GetRecord(ctx, "smsf", "sm-transactions", txKey)
		if err != nil {
			return tx, err
		}
		return tx, json.Unmarshal(rec.Body, &tx)
	}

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

	// MT delivery — arms TC1* + TR1N.
	mtBody, _ := json.Marshal(map[string]any{
		"scAddress":    "+12065550100",
		"originMsisdn": "+447700900123",
		"text":         "supervised delivery",
	})
	mtResp, err := http.Post("http://"+app.SBIAddr()+base+"/mt-sms", "application/json", bytes.NewReader(mtBody))
	if err != nil {
		t.Fatalf("POST mt-sms: %v", err)
	}
	_ = mtResp.Body.Close()
	if mtResp.StatusCode != http.StatusOK {
		t.Fatalf("DeliverMT: status %d, want 200", mtResp.StatusCode)
	}

	// The transaction record must exist in Wait for CP-ACK / Wait for
	// RP-ACK.
	tx, err := getTx()
	if err != nil {
		t.Fatalf("transaction record after DeliverMT: %v", err)
	}
	if tx.CPState != "wait-cp-ack" || tx.RPState != "wait-rp-ack" {
		t.Fatalf("transaction after DeliverMT = %+v, want wait-cp-ack/wait-rp-ack", tx)
	}

	// No CP-ACK ⇒ TC1* (10s) fires via the etcd scheduler and the
	// CP-DATA is retransmitted: the AMF sees a second N1 payload
	// identical to the first.
	deadline := time.Now().Add(30 * time.Second)
	for time.Now().Before(deadline) {
		if len(amf.captured()) >= 2 {
			break
		}
		time.Sleep(200 * time.Millisecond)
	}
	captured := amf.captured()
	if len(captured) < 2 {
		t.Fatalf("AMF captured %d N1 payloads, want ≥2 (TC1* retransmission)", len(captured))
	}
	if !bytes.Equal(captured[0], captured[1]) {
		t.Fatalf("retransmitted CP-DATA differs from the original")
	}
	tx, err = getTx()
	if err != nil {
		t.Fatalf("transaction record after retransmission: %v", err)
	}
	if tx.CPRetrans < 1 {
		t.Fatalf("cpRetrans = %d after TC1* fire, want ≥1", tx.CPRetrans)
	}

	// UE sends CP-ACK (TI flag set — answering the network-originated
	// transaction): TC1* cancelled, SMC-5G → Wait for CP DATA.
	postPayload := func(recID string, payload []byte) int {
		rec, _ := json.Marshal(gen.SmsRecordData{SmsRecordId: recID, SmsPayload: &payload})
		up, err := http.Post("http://"+app.SBIAddr()+base+"/sendsms", "application/json", bytes.NewReader(rec))
		if err != nil {
			t.Fatalf("POST sendsms (%s): %v", recID, err)
		}
		_ = up.Body.Close()
		return up.StatusCode
	}
	if code := postPayload("cp-ack-1", nassms.BuildCPAck(0x08)); code != http.StatusNoContent {
		t.Fatalf("CP-ACK uplink: status %d, want 204", code)
	}
	tx, err = getTx()
	if err != nil {
		t.Fatalf("transaction record after CP-ACK: %v", err)
	}
	if tx.CPState != "wait-cp-data" || tx.RPState != "wait-rp-ack" {
		t.Fatalf("transaction after CP-ACK = %+v, want wait-cp-data/wait-rp-ack", tx)
	}

	// UE sends CP-DATA(RP-ACK ref=0x01): TR1N cancelled, transaction
	// complete (record tombstoned), CP-ACK returned downlink.
	before := len(amf.captured())
	rpAck := nassms.EncodeCPData(0x08, []byte{nassms.RPAckMSToNet, 0x01})
	if code := postPayload("rp-ack-1", rpAck); code != http.StatusNoContent {
		t.Fatalf("RP-ACK uplink: status %d, want 204", code)
	}
	if _, err = getTx(); !errors.Is(err, state.ErrNotFound) {
		t.Fatalf("transaction record after RP-ACK: err = %v, want ErrNotFound (tombstoned)", err)
	}
	// The SMSF CP-ACKs the UE's CP-DATA (TS 24.011 §5.3.2.2).
	deadline = time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if len(amf.captured()) > before {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	captured = amf.captured()
	if len(captured) <= before {
		t.Fatalf("no downlink CP-ACK after the UE's RP-ACK")
	}
	last := captured[len(captured)-1]
	if len(last) != 2 || last[1] != nassms.CPAck {
		t.Fatalf("last downlink payload = %x, want a CP-ACK", last)
	}
}
