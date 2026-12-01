// Copyright (c) 2026 MakeMyTechnology. All rights reserved.

package amf_test

import (
	"context"
	"encoding/hex"
	"fmt"
	"net/http"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/testcontainers/testcontainers-go"
	"github.com/testcontainers/testcontainers-go/wait"

	asnruntime "github.com/makemytechnology/asn1go/pkg/runtime"
	genngap "github.com/makemytechnology/mmt-studio-core/codecs/gen/ngap"
	"github.com/makemytechnology/mmt-studio-core/nf/amf"
	amfngap "github.com/makemytechnology/mmt-studio-core/nf/amf/internal/ngap"
	"github.com/makemytechnology/mmt-studio-core/nf/amf/ngap/wire"
	"github.com/makemytechnology/mmt-studio-core/nf/udsf"
	"github.com/makemytechnology/mmt-studio-core/platform/state"
)

// --- containers + helpers ---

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
		t.Skipf("skip: cannot start valkey (Docker?): %v", err)
	}
	host, _ := c.Host(ctx)
	port, _ := c.MappedPort(ctx, "6379")
	return host + ":" + port.Port(), func() { _ = testcontainers.TerminateContainer(c) }
}

// startUDSF brings up the in-process UDSF NF pointing at the given
// Valkey, and returns its SBI base URL.
func startUDSF(t *testing.T, valkeyEndpoint string) (sbiURL string, stop func()) {
	t.Helper()
	app, err := udsf.NewWithValkey(valkeyEndpoint, "127.0.0.1:0", "127.0.0.1:0", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("udsf.NewWithValkey: %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- app.Run(ctx) }()

	deadline := time.Now().Add(20 * time.Second)
	for time.Now().Before(deadline) {
		resp, err := http.Get("http://" + app.ProbeAddr() + "/readyz")
		if err == nil {
			_ = resp.Body.Close()
			if resp.StatusCode == http.StatusOK {
				return "http://" + app.SBIAddr(), func() {
					cancel()
					<-done
				}
			}
		}
		time.Sleep(50 * time.Millisecond)
	}
	cancel()
	<-done
	t.Fatal("UDSF never became ready")
	return "", nil
}

func defaultIdentity(name string) amfngap.AMFIdentity {
	plmn := decodeHex("02f839")
	return amfngap.AMFIdentity{
		AMFName: name,
		ServedGUAMIs: []amfngap.ServedGUAMI{{
			PLMN:        plmn,
			AMFRegionID: 0xC0,
			AMFSetID:    1,
			AMFPointer:  0,
		}},
		PLMNSupportList: []amfngap.PLMNSupport{{
			PLMN:    plmn,
			SNSSAIs: []amfngap.SNSSAI{{SST: 0x01}},
		}},
		RelativeAMFCapacity: 128,
	}
}

func decodeHex(s string) []byte {
	b, err := hex.DecodeString(s)
	if err != nil {
		panic(err)
	}
	return b
}

// startAMF brings up an AMF pointing at the given UDSF, with its NGAP
// listener bound to a TCP ":0" port.
func startAMF(t *testing.T, udsfURL, amfName string) (app *amf.App, stop func()) {
	t.Helper()
	cfg := amf.Config{
		UDSF: state.Config{
			Endpoint:        udsfURL,
			APIVersion:      "v1",
			RequestTimeout:  5 * time.Second,
			DialTimeout:     2 * time.Second,
			IdleConnTimeout: 10 * time.Second,
		},
		NfInstanceId:  uuid.New(),
		NGAPAddr:      "127.0.0.1:0",
		NGAPTransport: "tcp", // Explicit in-process test transport.
		SBIAddr:       "127.0.0.1:0",
		ProbeAddr:     "127.0.0.1:0",
		MetricsAddr:   "127.0.0.1:0",
		Identity:      defaultIdentity(amfName),
	}
	a, err := amf.New(cfg)
	if err != nil {
		t.Fatalf("amf.New: %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- a.Run(ctx) }()

	deadline := time.Now().Add(20 * time.Second)
	for time.Now().Before(deadline) {
		resp, err := http.Get("http://" + a.ProbeAddr() + "/readyz")
		if err == nil {
			_ = resp.Body.Close()
			if resp.StatusCode == http.StatusOK {
				return a, func() {
					cancel()
					<-done
				}
			}
		}
		time.Sleep(50 * time.Millisecond)
	}
	cancel()
	<-done
	t.Fatal("AMF never became ready")
	return nil, nil
}

// --- stub gNB ---

// buildNGSetupRequestPDU builds an NG Setup Request PDU wire-bytes
// from a stub gNB's parameters, ready to send on stream 0.
func buildNGSetupRequestPDU(t *testing.T, gnbIDHex, name, plmnHex string, tac []byte) []byte {
	t.Helper()
	plmn := decodeHex(plmnHex)
	gnbIDRaw := decodeHex(gnbIDHex)

	bitString := asnruntime.BitString{Bytes: gnbIDRaw, BitLength: uint64(len(gnbIDRaw) * 8)}
	if bitString.BitLength < 22 {
		bitString.BitLength = 22 // codec constrains GNBID to 22..32 bits
	}
	if bitString.BitLength > 32 {
		bitString.BitLength = 32
	}

	gnbID := genngap.GNBID{
		Present: genngap.GNBIDPresentGNBID,
		GNBID:   &bitString,
	}
	globalGNB := genngap.GlobalGNBID{
		PLMNIdentity: genngap.PLMNIdentity(plmn),
		GNBID:        gnbID,
	}
	ranID := genngap.GlobalRANNodeID{
		Present:     genngap.GlobalRANNodeIDPresentGlobalGNBID,
		GlobalGNBID: &globalGNB,
	}
	ranName := genngap.RANNodeName(name)
	pagingDRX := genngap.PagingDRX(genngap.PagingDRXV128)
	supported := genngap.SupportedTAList{
		genngap.SupportedTAItem{
			TAC: genngap.TAC(tac),
			BroadcastPLMNList: genngap.BroadcastPLMNList{
				genngap.BroadcastPLMNItem{
					PLMNIdentity: genngap.PLMNIdentity(plmn),
					TAISliceSupportList: genngap.SliceSupportList{
						{SNSSAI: genngap.SNSSAI{SST: genngap.SST([]byte{0x01})}},
					},
				},
			},
		},
	}

	req := genngap.NGSetupRequest{
		ProtocolIEs: []genngap.NGSetupRequestIEsEntry{
			{
				Id:          genngap.ProtocolIEID(genngap.IdGlobalRANNodeID),
				Criticality: genngap.CriticalityReject,
				Value: genngap.NGSetupRequestIEsValue{
					Present:         genngap.NGSetupRequestIEsValuePresentGlobalRANNodeID,
					GlobalRANNodeID: &ranID,
				},
			},
			{
				Id:          genngap.ProtocolIEID(genngap.IdRANNodeName),
				Criticality: genngap.CriticalityIgnore,
				Value: genngap.NGSetupRequestIEsValue{
					Present:     genngap.NGSetupRequestIEsValuePresentRANNodeName,
					RANNodeName: &ranName,
				},
			},
			{
				Id:          genngap.ProtocolIEID(genngap.IdSupportedTAList),
				Criticality: genngap.CriticalityReject,
				Value: genngap.NGSetupRequestIEsValue{
					Present:         genngap.NGSetupRequestIEsValuePresentSupportedTAList,
					SupportedTAList: &supported,
				},
			},
			{
				Id:          genngap.ProtocolIEID(genngap.IdDefaultPagingDRX),
				Criticality: genngap.CriticalityIgnore,
				Value: genngap.NGSetupRequestIEsValue{
					Present:   genngap.NGSetupRequestIEsValuePresentPagingDRX,
					PagingDRX: &pagingDRX,
				},
			},
		},
	}

	inner, err := req.MarshalAPER()
	if err != nil {
		t.Fatalf("MarshalAPER NGSetupRequest: %v", err)
	}
	pdu, err := wire.Encode(&wire.Envelope{
		Type:          wire.InitiatingMessage,
		ProcedureCode: 21, // id-NGSetup per TS 38.413 §9.4
		Criticality:   wire.CriticalityReject,
		Value:         inner,
	})
	if err != nil {
		t.Fatalf("wire.Encode: %v", err)
	}
	return pdu
}

func decodeNGSetupResponse(t *testing.T, pdu []byte) *genngap.NGSetupResponse {
	t.Helper()
	env, err := wire.Decode(pdu)
	if err != nil {
		t.Fatalf("wire.Decode: %v", err)
	}
	if env.Type != wire.SuccessfulOutcome {
		t.Fatalf("response is %s, want SuccessfulOutcome (procCode=%d)", env.Type.String(), env.ProcedureCode)
	}
	if env.ProcedureCode != 21 {
		t.Fatalf("response procedureCode = %d, want 21 (NGSetup)", env.ProcedureCode)
	}
	resp := &genngap.NGSetupResponse{}
	if err := resp.UnmarshalAPER(env.Value); err != nil {
		t.Fatalf("UnmarshalAPER NGSetupResponse: %v", err)
	}
	return resp
}

// --- tests ---

func TestAMF_NGSetup_HappyPath(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	vk, down := startValkey(t, ctx)
	defer down()

	udsfURL, udsfStop := startUDSF(t, vk)
	defer udsfStop()

	amfApp, amfStop := startAMF(t, udsfURL, "amf-test-1")
	defer amfStop()

	// Stub gNB connects over TCP framing and runs the NG Setup
	// handshake against the AMF.
	gnb, err := amfngap.DialTCP(amfApp.NGAPAddr())
	if err != nil {
		t.Fatalf("DialTCP: %v", err)
	}
	defer gnb.Close()

	req := buildNGSetupRequestPDU(t, "12345678", "stub-gnb-001", "02f839", []byte{0x00, 0x00, 0x01})
	if err := gnb.Send(req, 0); err != nil {
		t.Fatalf("send: %v", err)
	}
	pdu, _, err := gnb.Recv()
	if err != nil {
		t.Fatalf("recv: %v", err)
	}
	resp := decodeNGSetupResponse(t, pdu)

	// Spot-check IEs.
	var sawAMFName, sawGUAMI, sawPLMNList, sawCapacity bool
	for _, ie := range resp.ProtocolIEs {
		switch int64(ie.Id) {
		case int64(genngap.IdAMFName):
			if ie.Value.AMFName != nil && string(*ie.Value.AMFName) == "amf-test-1" {
				sawAMFName = true
			}
		case int64(genngap.IdServedGUAMIList):
			if ie.Value.ServedGUAMIList != nil && len(*ie.Value.ServedGUAMIList) > 0 {
				sawGUAMI = true
			}
		case int64(genngap.IdPLMNSupportList):
			if ie.Value.PLMNSupportList != nil && len(*ie.Value.PLMNSupportList) > 0 {
				sawPLMNList = true
			}
		case int64(genngap.IdRelativeAMFCapacity):
			if ie.Value.RelativeAMFCapacity != nil && *ie.Value.RelativeAMFCapacity == 128 {
				sawCapacity = true
			}
		}
	}
	if !sawAMFName || !sawGUAMI || !sawPLMNList || !sawCapacity {
		t.Fatalf("response IE check failed: AMFName=%v GUAMI=%v PLMNList=%v Capacity=%v",
			sawAMFName, sawGUAMI, sawPLMNList, sawCapacity)
	}

	// gNB context should be in UDSF.
	sc, err := state.New(state.Config{
		Endpoint:        udsfURL,
		APIVersion:      "v1",
		RequestTimeout:  3 * time.Second,
		DialTimeout:     2 * time.Second,
		IdleConnTimeout: 10 * time.Second,
	})
	if err != nil {
		t.Fatalf("state.New: %v", err)
	}
	if err := sc.Start(ctx); err != nil {
		t.Fatalf("state.Start: %v", err)
	}
	defer sc.Stop(ctx)

	rec, err := sc.GetRecord(ctx, "amf", "gnb-ctx", "gnb-12345678")
	if err != nil {
		t.Fatalf("gNB context not in UDSF: %v", err)
	}
	if len(rec.Body) == 0 {
		t.Fatal("UDSF gNB record is empty")
	}
}

// TestAMF_NGSetup_FailoverViaUDSF is the slice-1 north-star sub-test:
// two AMF replicas share one UDSF. The gNB does NG Setup against AMF-1;
// AMF-1 is killed; the gNB reconnects to AMF-2, redoes NG Setup, and
// AMF-2 accepts — the per-gNB context surviving via UDSF.
func TestAMF_NGSetup_FailoverViaUDSF(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	vk, down := startValkey(t, ctx)
	defer down()

	udsfURL, udsfStop := startUDSF(t, vk)
	defer udsfStop()

	// Replica 1.
	amf1, stop1 := startAMF(t, udsfURL, "amf-1")
	addr1 := amf1.NGAPAddr()
	gnb1, err := amfngap.DialTCP(addr1)
	if err != nil {
		t.Fatalf("DialTCP amf-1: %v", err)
	}
	req := buildNGSetupRequestPDU(t, "abcdef01", "stub-gnb-002", "02f839", []byte{0x00, 0x00, 0x02})
	if err := gnb1.Send(req, 0); err != nil {
		t.Fatalf("send to amf-1: %v", err)
	}
	resp1pdu, _, err := gnb1.Recv()
	if err != nil {
		t.Fatalf("recv from amf-1: %v", err)
	}
	_ = decodeNGSetupResponse(t, resp1pdu) // assert success type
	_ = gnb1.Close()

	// Record the original RegisteredAt so we can assert it survives.
	sc, _ := state.New(state.Config{
		Endpoint:        udsfURL,
		APIVersion:      "v1",
		RequestTimeout:  3 * time.Second,
		DialTimeout:     2 * time.Second,
		IdleConnTimeout: 10 * time.Second,
	})
	_ = sc.Start(ctx)
	defer sc.Stop(ctx)
	recBefore, err := sc.GetRecord(ctx, "amf", "gnb-ctx", "gnb-abcdef01")
	if err != nil {
		t.Fatalf("pre-failover GetRecord: %v", err)
	}

	// Kill replica 1.
	stop1()

	// Replica 2 starts and the same stub gNB reconnects.
	amf2, stop2 := startAMF(t, udsfURL, "amf-2")
	defer stop2()
	gnb2, err := amfngap.DialTCP(amf2.NGAPAddr())
	if err != nil {
		t.Fatalf("DialTCP amf-2: %v", err)
	}
	defer gnb2.Close()
	if err := gnb2.Send(req, 0); err != nil {
		t.Fatalf("send to amf-2: %v", err)
	}
	resp2pdu, _, err := gnb2.Recv()
	if err != nil {
		t.Fatalf("recv from amf-2: %v", err)
	}
	resp2 := decodeNGSetupResponse(t, resp2pdu)

	// Check AMF-2's name in the response confirms we hit the new replica.
	var name string
	for _, ie := range resp2.ProtocolIEs {
		if int64(ie.Id) == int64(genngap.IdAMFName) && ie.Value.AMFName != nil {
			name = string(*ie.Value.AMFName)
		}
	}
	if name != "amf-2" {
		t.Fatalf("response AMFName = %q, want amf-2", name)
	}

	// UDSF record should still be there. RegisteredAt must equal the
	// pre-failover timestamp (idempotent NG re-setup preserves it),
	// while LastSetupAt should advance.
	recAfter, err := sc.GetRecord(ctx, "amf", "gnb-ctx", "gnb-abcdef01")
	if err != nil {
		t.Fatalf("post-failover GetRecord: %v", err)
	}
	if !bytesEqualField(recBefore.Body, recAfter.Body, "globalGnbIdHex") {
		t.Fatal("globalGnbIdHex changed across failover")
	}
	if !bytesEqualField(recBefore.Body, recAfter.Body, "registeredAt") {
		t.Fatal("registeredAt did NOT survive failover — idempotent NG re-setup is broken")
	}
	if bytesEqualField(recBefore.Body, recAfter.Body, "lastSetupAt") {
		t.Fatal("lastSetupAt unchanged across failover — should advance on re-setup")
	}
}

// --- slice 2a: Initial UE Message → Registration Reject ---

// buildInitialUEMessagePDU constructs an NGAP InitialUEMessage
// carrying a NAS Registration Request from a SUCI-identified UE.
// The Registration Request is encoded as: header (EPD=0x7e, SHT=0,
// MT=0x41) + RegistrationType + KSI + LV(MobileIdentity).
func buildInitialUEMessagePDU(t *testing.T, ranUeNgapID int64, suciHex string) []byte {
	t.Helper()
	// Hand-roll the minimal NAS Registration Request (TS 24.501
	// §8.2.6) — header byte + 0x00 (SHT=0) + 0x41 (msg type) +
	// 1-byte RegistrationType+KSI (initial=0x01, KSI=7=0x70) +
	// LV-encoded MobileIdentity5GS (length byte + bytes).
	suci := decodeHex(suciHex)
	if len(suci) > 255 {
		t.Fatal("test SUCI too long")
	}
	nas := []byte{
		0x7e, // EPD = 5GMM
		0x00, // Security header type = plain
		0x41, // Message type = Registration Request (65)
		0x71, // KSI (high nibble = 7 → "no key") + RegistrationType (low nibble = 1 → initial)
		// LVE-encoded MobileIdentity5GS (2-byte length, big-endian).
		byte(len(suci) >> 8),
		byte(len(suci) & 0xff),
	}
	nas = append(nas, suci...)
	// Initial registration must include UE Security Capability unless it
	// is a periodic update (local TS 24.501 V19.6.2 §8.2.6.4). Value
	// reports EA0/1/2 and IA1/2, matching the OAI UE capture.
	nas = append(nas, 0x2e, 0x02, 0xe0, 0x60)

	// Wrap in NGAP InitialUEMessage with the mandatory IEs.
	rid := genngap.RANUENGAPID(ranUeNgapID)
	pdu := genngap.NASPDU(append([]byte(nil), nas...))
	rrcCause := genngap.RRCEstablishmentCauseMoSignalling

	// UserLocationInformation — mandatory per TS 38.413 §9.2.5.1.
	// Build a minimal NR variant: TAI + NR-CGI from one synthesised
	// cell. Most fields are operator-irrelevant for this test —
	// they just need to be syntactically present.
	plmn := decodeHex("02f839")
	tai := genngap.TAI{
		PLMNIdentity: genngap.PLMNIdentity(plmn),
		TAC:          genngap.TAC([]byte{0x00, 0x00, 0x01}),
	}
	cellID := asnruntime.BitString{Bytes: []byte{0, 0, 0, 0, 0x10}, BitLength: 36}
	nrCGI := genngap.NRCGI{
		PLMNIdentity:   genngap.PLMNIdentity(plmn),
		NRCellIdentity: genngap.NRCellIdentity(cellID),
	}
	uli := genngap.UserLocationInformation{
		Present: genngap.UserLocationInformationPresentUserLocationInformationNR,
		UserLocationInformationNR: &genngap.UserLocationInformationNR{
			NRCGI: nrCGI,
			TAI:   tai,
		},
	}

	msg := genngap.InitialUEMessage{
		ProtocolIEs: []genngap.InitialUEMessageIEsEntry{
			{
				Id:          genngap.ProtocolIEID(genngap.IdRANUENGAPID),
				Criticality: genngap.CriticalityReject,
				Value: genngap.InitialUEMessageIEsValue{
					Present:     genngap.InitialUEMessageIEsValuePresentRANUENGAPID,
					RANUENGAPID: &rid,
				},
			},
			{
				Id:          genngap.ProtocolIEID(genngap.IdNASPDU),
				Criticality: genngap.CriticalityReject,
				Value: genngap.InitialUEMessageIEsValue{
					Present: genngap.InitialUEMessageIEsValuePresentNASPDU,
					NASPDU:  &pdu,
				},
			},
			{
				Id:          genngap.ProtocolIEID(genngap.IdUserLocationInformation),
				Criticality: genngap.CriticalityReject,
				Value: genngap.InitialUEMessageIEsValue{
					Present:                 genngap.InitialUEMessageIEsValuePresentUserLocationInformation,
					UserLocationInformation: &uli,
				},
			},
			{
				Id:          genngap.ProtocolIEID(genngap.IdRRCEstablishmentCause),
				Criticality: genngap.CriticalityIgnore,
				Value: genngap.InitialUEMessageIEsValue{
					Present:               genngap.InitialUEMessageIEsValuePresentRRCEstablishmentCause,
					RRCEstablishmentCause: &rrcCause,
				},
			},
		},
	}
	inner, err := msg.MarshalAPER()
	if err != nil {
		t.Fatalf("MarshalAPER InitialUEMessage: %v", err)
	}
	out, err := wire.Encode(&wire.Envelope{
		Type:          wire.InitiatingMessage,
		ProcedureCode: 15, // id-InitialUEMessage per TS 38.413 §9.4
		Criticality:   wire.CriticalityIgnore,
		Value:         inner,
	})
	if err != nil {
		t.Fatalf("wire.Encode: %v", err)
	}
	return out
}

func decodeDownlinkNASTransport(t *testing.T, pdu []byte) (amfID, ranID int64, nas []byte) {
	t.Helper()
	env, err := wire.Decode(pdu)
	if err != nil {
		t.Fatalf("wire.Decode: %v", err)
	}
	if env.ProcedureCode != 4 {
		t.Fatalf("expected DownlinkNASTransport (procCode=4), got %d", env.ProcedureCode)
	}
	dl := &genngap.DownlinkNASTransport{}
	if err := dl.UnmarshalAPER(env.Value); err != nil {
		t.Fatalf("UnmarshalAPER DownlinkNASTransport: %v", err)
	}
	for _, ie := range dl.ProtocolIEs {
		switch int64(ie.Id) {
		case int64(genngap.IdAMFUENGAPID):
			if ie.Value.AMFUENGAPID != nil {
				amfID = int64(*ie.Value.AMFUENGAPID)
			}
		case int64(genngap.IdRANUENGAPID):
			if ie.Value.RANUENGAPID != nil {
				ranID = int64(*ie.Value.RANUENGAPID)
			}
		case int64(genngap.IdNASPDU):
			if ie.Value.NASPDU != nil {
				nas = append([]byte(nil), []byte(*ie.Value.NASPDU)...)
			}
		}
	}
	return amfID, ranID, nas
}

func decodeInitialContextSetupRequest(t *testing.T, pdu []byte) (amfID, ranID int64, nas []byte) {
	t.Helper()
	env, err := wire.Decode(pdu)
	if err != nil {
		t.Fatalf("wire.Decode: %v", err)
	}
	if env.ProcedureCode != 14 || env.Type != wire.InitiatingMessage {
		t.Fatalf("expected InitialContextSetupRequest (procCode=14), got type=%v procedure=%d", env.Type, env.ProcedureCode)
	}
	var req genngap.InitialContextSetupRequest
	if err := req.UnmarshalAPER(env.Value); err != nil {
		t.Fatalf("UnmarshalAPER InitialContextSetupRequest: %v", err)
	}
	for i := range req.ProtocolIEs {
		ie := &req.ProtocolIEs[i]
		switch int64(ie.Id) {
		case int64(genngap.IdAMFUENGAPID):
			if ie.Value.AMFUENGAPID != nil {
				amfID = int64(*ie.Value.AMFUENGAPID)
			}
		case int64(genngap.IdRANUENGAPID):
			if ie.Value.RANUENGAPID != nil {
				ranID = int64(*ie.Value.RANUENGAPID)
			}
		case int64(genngap.IdNASPDU):
			if ie.Value.NASPDU != nil {
				nas = append([]byte(nil), []byte(*ie.Value.NASPDU)...)
			}
		}
	}
	return amfID, ranID, nas
}

// decodePostSMCompleteNAS accepts the two valid outcomes used by tests:
// admitted registration is carried in Initial Context Setup; a rejected
// registration remains a Downlink NAS Transport because no RAN context is
// established.
func decodePostSMCompleteNAS(t *testing.T, pdu []byte) (procedure int64, amfID, ranID int64, nas []byte) {
	t.Helper()
	env, err := wire.Decode(pdu)
	if err != nil {
		t.Fatalf("wire.Decode: %v", err)
	}
	switch env.ProcedureCode {
	case 14:
		amfID, ranID, nas = decodeInitialContextSetupRequest(t, pdu)
	case 4:
		amfID, ranID, nas = decodeDownlinkNASTransport(t, pdu)
	default:
		t.Fatalf("unexpected post-SMComplete NGAP procedure %d", env.ProcedureCode)
	}
	return env.ProcedureCode, amfID, ranID, nas
}

// Slice 2a's stand-alone Reject test is superseded by the slice-2b
// auth test (TestAMF_FiveGAKA_FullAuth, in app_5gaka_test.go), which
// exercises the same InitialUEMessage path PLUS the Nausf-driven
// Auth Request/Response loop. Helpers buildInitialUEMessagePDU /
// decodeDownlinkNASTransport are retained for use by the auth test.

// wrapUplinkNAS bundles a NAS payload into an NGAP UplinkNASTransport
// PDU. Used by app_5gaka_test.go after the gNB receives an Auth
// Request and the stub UE computes RES* — the AuthResponse goes
// back via UplinkNASTransport (TS 38.413 §9.2.5.4).
func wrapUplinkNAS(t *testing.T, amfUeNgapID, ranUeNgapID int64, nas []byte) []byte {
	t.Helper()
	amfID := genngap.AMFUENGAPID(amfUeNgapID)
	ranID := genngap.RANUENGAPID(ranUeNgapID)
	pdu := genngap.NASPDU(append([]byte(nil), nas...))

	// Minimal UserLocationInformation (NR), same as InitialUEMessage.
	plmn := decodeHex("02f839")
	tai := genngap.TAI{
		PLMNIdentity: genngap.PLMNIdentity(plmn),
		TAC:          genngap.TAC([]byte{0x00, 0x00, 0x01}),
	}
	cellID := asnruntime.BitString{Bytes: []byte{0, 0, 0, 0, 0x10}, BitLength: 36}
	nrCGI := genngap.NRCGI{
		PLMNIdentity:   genngap.PLMNIdentity(plmn),
		NRCellIdentity: genngap.NRCellIdentity(cellID),
	}
	uli := genngap.UserLocationInformation{
		Present: genngap.UserLocationInformationPresentUserLocationInformationNR,
		UserLocationInformationNR: &genngap.UserLocationInformationNR{
			NRCGI: nrCGI,
			TAI:   tai,
		},
	}

	msg := genngap.UplinkNASTransport{
		ProtocolIEs: []genngap.UplinkNASTransportIEsEntry{
			{
				Id:          genngap.ProtocolIEID(genngap.IdAMFUENGAPID),
				Criticality: genngap.CriticalityReject,
				Value: genngap.UplinkNASTransportIEsValue{
					Present:     genngap.UplinkNASTransportIEsValuePresentAMFUENGAPID,
					AMFUENGAPID: &amfID,
				},
			},
			{
				Id:          genngap.ProtocolIEID(genngap.IdRANUENGAPID),
				Criticality: genngap.CriticalityReject,
				Value: genngap.UplinkNASTransportIEsValue{
					Present:     genngap.UplinkNASTransportIEsValuePresentRANUENGAPID,
					RANUENGAPID: &ranID,
				},
			},
			{
				Id:          genngap.ProtocolIEID(genngap.IdNASPDU),
				Criticality: genngap.CriticalityReject,
				Value: genngap.UplinkNASTransportIEsValue{
					Present: genngap.UplinkNASTransportIEsValuePresentNASPDU,
					NASPDU:  &pdu,
				},
			},
			{
				Id:          genngap.ProtocolIEID(genngap.IdUserLocationInformation),
				Criticality: genngap.CriticalityIgnore,
				Value: genngap.UplinkNASTransportIEsValue{
					Present:                 genngap.UplinkNASTransportIEsValuePresentUserLocationInformation,
					UserLocationInformation: &uli,
				},
			},
		},
	}
	inner, err := msg.MarshalAPER()
	if err != nil {
		t.Fatalf("MarshalAPER UplinkNASTransport: %v", err)
	}
	out, err := wire.Encode(&wire.Envelope{
		Type:          wire.InitiatingMessage,
		ProcedureCode: 46, // id-UplinkNASTransport per TS 38.413 §9.4
		Criticality:   wire.CriticalityIgnore,
		Value:         inner,
	})
	if err != nil {
		t.Fatalf("wire.Encode UplinkNAS: %v", err)
	}
	return out
}

// bytesEqualField is a tiny JSON-aware comparator: extracts the value
// at top-level field name from both bodies and returns true iff they
// are equal. Returns false on parse error.
func bytesEqualField(a, b []byte, field string) bool {
	av := extractJSONField(a, field)
	bv := extractJSONField(b, field)
	return av != "" && av == bv
}

func extractJSONField(body []byte, field string) string {
	needle := fmt.Sprintf("%q:", field)
	i := indexOf(body, []byte(needle))
	if i < 0 {
		return ""
	}
	rest := body[i+len(needle):]
	// crude: read until next comma or }
	end := 0
	for end < len(rest) {
		c := rest[end]
		if c == ',' || c == '}' {
			break
		}
		end++
	}
	return string(rest[:end])
}

func indexOf(haystack, needle []byte) int {
outer:
	for i := 0; i+len(needle) <= len(haystack); i++ {
		for j := range needle {
			if haystack[i+j] != needle[j] {
				continue outer
			}
		}
		return i
	}
	return -1
}
