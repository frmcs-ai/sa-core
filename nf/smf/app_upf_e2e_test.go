// Copyright (c) 2026 MakeMyTechnology. All rights reserved.

//go:build upf_e2e

// This is the north-star failover flow wired to the REAL ported UPF
// (DPDK dataplane + PFCP server) instead of the fake UPF emulator in
// app_test.go. It is gated behind the `upf_e2e` build tag because it
// pulls in cgo + DPDK; normal `go test ./nf/smf/` stays cgo-free and
// uses the fake UPF.
//
// Run (from repo root, DPDK built under libs/dpdk-25.11/build):
//
//	PKG_CONFIG_PATH=$PWD/libs/dpdk-25.11/build/meson-private \
//	CGO_ENABLED=1 \
//	UPF_DPDK_DRIVER_DIR=$PWD/libs/dpdk-25.11/build/drivers \
//	UPF_EAL_EXTRA_ARGS="--no-huge --file-prefix=smfupfe2e" \
//	go test -tags upf_e2e -run TestSMF_Failover_RealUPF ./nf/smf/
package smf_test

import (
	"bytes"
	"context"
	"encoding/json"
	"net"
	"net/http"
	"os"
	"testing"
	"time"

	asnrt "github.com/makemytechnology/asn1go/pkg/runtime"
	nas "github.com/makemytechnology/mmt-studio-core/codecs/gen/nas"
	ngap "github.com/makemytechnology/mmt-studio-core/codecs/gen/ngap"
	gen "github.com/makemytechnology/mmt-studio-core/codecs/gen/sbi/nsmf_pdusession"
	"github.com/makemytechnology/mmt-studio-core/infra/sbi"
	"github.com/makemytechnology/mmt-studio-core/nf/pcf"
	"github.com/makemytechnology/mmt-studio-core/nf/udsf"
	"github.com/makemytechnology/mmt-studio-core/nf/upf"
	upfpfcp "github.com/makemytechnology/mmt-studio-core/nf/upf/pfcp"
)

// startRealUPF brings up the ported UPF (DPDK dataplane + PFCP/N4
// server) once and returns its N4 address plus a C-dataplane session
// counter. Skips the test when EAL can't initialize (no DPDK driver
// dir / hugepages).
func startRealUPF(t *testing.T) (n4Addr string, sessionCount func() uint32) {
	t.Helper()
	if os.Getenv("UPF_EAL_EXTRA_ARGS") == "" {
		os.Setenv("UPF_EAL_EXTRA_ARGS", "--no-huge --file-prefix=smfupfe2e")
	}
	os.Setenv("UPF_MODE", "socket")
	os.Setenv("UPF_DPDK_MEM_MB", "256")

	if err := upf.Default.Init(); err != nil {
		t.Skipf("skip: UPF dataplane init failed (need DPDK driver dir + --no-huge): %v", err)
	}
	t.Cleanup(func() { upf.Default.Shutdown() })

	srv, err := upfpfcp.NewTransport("127.0.0.1:0")
	if err != nil {
		t.Fatalf("UPF PFCP transport: %v", err)
	}
	t.Cleanup(func() { srv.Close() })
	_ = upfpfcp.NewHandler(srv, upf.NewManagerHook(upf.Bridge()))
	return srv.LocalAddr().String(), func() uint32 { return upf.Bridge().SessionCount() }
}

// TestSMF_Failover_RealUPF is the Phase-3 north-star (kill pod → peer
// serves from UDSF) with the real UPF as the shared stateful anchor:
//
//   - SMF replica A establishes a PDU session → the real UPF installs
//     it in its DPDK session table (count 0 → 1) and UP-allocates the
//     N3 F-TEID.
//   - Replica A is killed. The UPF session PERSISTS (the UPF is the
//     stateful UP; the SMF is stateless).
//   - Replica B (same Postgres/UDSF/PCF, same UPF) reads the SM
//     context from UDSF and drives the SAME UPF session by its UP-SEID:
//     Update (activate downlink) then Release — count 1 → 0.
//
// This is the real Pattern A: the stateless SMF fails over while the
// UPF holds UP state, re-driven over N4 without re-establishment.
func TestSMF_Failover_RealUPF(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Minute)
	defer cancel()

	dsn, downPG := startPostgres(t, ctx)
	defer downPG()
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

	pcfApp, err := pcf.NewWithDeps(writePolicy(t), udsfEP, "127.0.0.1:0", "127.0.0.1:0", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("pcf.NewWithDeps: %v", err)
	}
	pcfCtx, cancelPCF := context.WithCancel(context.Background())
	pcfDone := make(chan error, 1)
	go func() { pcfDone <- pcfApp.Run(pcfCtx) }()
	defer func() { cancelPCF(); <-pcfDone }()
	waitReady(t, pcfApp.ProbeAddr())

	// The REAL UPF — one shared instance for both SMF replicas.
	upfAddr, upfSessions := startRealUPF(t)
	amfSrv, n1n2Ch := startFakeAMF(t)

	if n := upfSessions(); n != 0 {
		t.Fatalf("UPF session count = %d at start, want 0", n)
	}

	smfA, stopA := startSMF(t, dsn, udsfEP, "http://"+pcfApp.SBIAddr(), amfSrv.URL, upfAddr)

	// --- 1. Establish on replica A -------------------------------------
	const supi = "imsi-001010000000001"
	const psi = 5
	n1 := buildEstablishmentRequest(t, psi, 1)
	createJSON, _ := json.Marshal(map[string]any{
		"supi":               supi,
		"pduSessionId":       psi,
		"dnn":                "internet",
		"sNssai":             map[string]any{"sst": 1, "sd": "010203"},
		"servingNfId":        "9f7d5a3c-1b2e-4d6f-8a90-123456789abc",
		"servingNetwork":     map[string]any{"mcc": "001", "mnc": "01"},
		"anType":             "3GPP_ACCESS",
		"ratType":            "NR",
		"requestType":        "INITIAL_REQUEST",
		"smContextStatusUri": "http://amf.test/callbacks/sm-context-status/1",
		"n1SmMsg":            map[string]any{"contentId": "n1SmMsg"},
	})
	ct, body, err := sbi.BuildRelated(createJSON, []sbi.BinaryPart{
		{ContentID: "n1SmMsg", ContentType: sbi.ContentType5GNAS, Body: n1},
	})
	if err != nil {
		t.Fatalf("build multipart: %v", err)
	}
	resp, err := http.Post("http://"+smfA.SBIAddr()+"/nsmf-pdusession/v1/sm-contexts", ct, bytes.NewReader(body))
	if err != nil {
		t.Fatalf("POST sm-contexts: %v", err)
	}
	if resp.StatusCode != http.StatusCreated {
		raw := new(bytes.Buffer)
		_, _ = raw.ReadFrom(resp.Body)
		t.Fatalf("POST sm-contexts: status %d, want 201 (body: %s)", resp.StatusCode, raw.String())
	}
	_ = resp.Body.Close()

	// The real UPF installed the session in its DPDK dataplane.
	if n := upfSessions(); n != 1 {
		t.Fatalf("UPF session count = %d after establishment, want 1 (SMF rules must reach the real dataplane over N4)", n)
	}

	// --- 2. N1/N2 arrive at the (fake) AMF; N2 carries the UPF's
	//        UP-allocated N3 F-TEID (dynamic, unlike the fake UPF's
	//        hardcoded 0x1234). ------------------------------------------
	var capd n1n2Capture
	select {
	case capd = <-n1n2Ch:
	case <-time.After(15 * time.Second):
		t.Fatal("no N1N2MessageTransfer within 15s")
	}
	if len(capd.N1) == 0 || len(capd.N2) == 0 {
		t.Fatalf("N1N2 transfer incomplete: n1=%d n2=%d bytes", len(capd.N1), len(capd.N2))
	}
	if len(capd.N1) < 4 || capd.N1[1] != psi {
		t.Fatalf("N1 accept: bad header %x", capd.N1[:min(4, len(capd.N1))])
	}
	var accept nas.PDUSessionEstablishmentAccept
	if err := accept.Decode(capd.N1[4:]); err != nil {
		t.Fatalf("decode N1 accept: %v", err)
	}
	// 10.45.0.1 is the real UPF's DNN-side TUN gateway.  The first UE
	// allocation is base+2, matching the production SMF/IPAM contract.
	if accept.PDUAddress == nil || net.IP(accept.PDUAddress.Value[1:5]).String() != "10.45.0.2" {
		t.Fatalf("accept UE IP not 10.45.0.2 (first UE address after the UPF gateway): %v", accept.PDUAddress)
	}
	var transfer ngap.PDUSessionResourceSetupRequestTransfer
	if err := transfer.UnmarshalAPER(capd.N2); err != nil {
		t.Fatalf("decode N2 setup transfer: %v", err)
	}
	var n3TEID uint32
	for _, ie := range transfer.ProtocolIEs {
		if ie.Value.UPTransportLayerInformation != nil && ie.Value.UPTransportLayerInformation.GTPTunnel != nil {
			g := ie.Value.UPTransportLayerInformation.GTPTunnel
			n3TEID = uint32(g.GTPTEID[0])<<24 | uint32(g.GTPTEID[1])<<16 | uint32(g.GTPTEID[2])<<8 | uint32(g.GTPTEID[3])
		}
	}
	if n3TEID == 0 {
		t.Fatal("N2 setup transfer missing UP-allocated N3 F-TEID")
	}
	t.Logf("real UPF UP-allocated N3 F-TEID = %#x", n3TEID)

	// --- 3. NORTH-STAR: replica A dies; UPF session persists; replica
	//        B takes over from UDSF and drives the SAME UPF session. ----
	stopA()
	if n := upfSessions(); n != 1 {
		t.Fatalf("UPF session count = %d after killing SMF-A, want 1 (UPF is the stateful anchor; SMF death must NOT drop the session)", n)
	}

	smfB, stopB := startSMF(t, dsn, udsfEP, "http://"+pcfApp.SBIAddr(), amfSrv.URL, upfAddr)
	defer stopB()

	gnbTransfer := &ngap.PDUSessionResourceSetupResponseTransfer{
		DLQosFlowPerTNLInformation: ngap.QosFlowPerTNLInformation{
			UPTransportLayerInformation: ngap.UPTransportLayerInformation{
				Present: ngap.UPTransportLayerInformationPresentGTPTunnel,
				GTPTunnel: &ngap.GTPTunnel{
					TransportLayerAddress: ngap.TransportLayerAddress(asnrt.BitString{Bytes: []byte{192, 168, 1, 1}, BitLength: 32}),
					GTPTEID:               ngap.GTPTEID{0, 0, 0x56, 0x78},
				},
			},
			AssociatedQosFlowList: ngap.AssociatedQosFlowList{{QosFlowIdentifier: 1}},
		},
	}
	n2rsp, err := gnbTransfer.MarshalAPER()
	if err != nil {
		t.Fatalf("marshal setup response transfer: %v", err)
	}
	updJSON, _ := json.Marshal(map[string]any{
		"n2SmInfo":     map[string]any{"contentId": "n2Rsp"},
		"n2SmInfoType": "PDU_RES_SETUP_RSP",
	})
	uct, ubody, err := sbi.BuildRelated(updJSON, []sbi.BinaryPart{
		{ContentID: "n2Rsp", ContentType: sbi.ContentTypeNGAP, Body: n2rsp},
	})
	if err != nil {
		t.Fatalf("build modify multipart: %v", err)
	}
	ref := supi + "-5"
	modResp, err := http.Post("http://"+smfB.SBIAddr()+"/nsmf-pdusession/v1/sm-contexts/"+ref+"/modify", uct, bytes.NewReader(ubody))
	if err != nil {
		t.Fatalf("POST modify: %v", err)
	}
	if modResp.StatusCode != http.StatusOK {
		raw := new(bytes.Buffer)
		_, _ = raw.ReadFrom(modResp.Body)
		t.Fatalf("POST modify on replica B: status %d, want 200 (body: %s) — SM context must come from UDSF", modResp.StatusCode, raw.String())
	}
	var updated gen.SmContextUpdatedData
	_ = json.NewDecoder(modResp.Body).Decode(&updated)
	_ = modResp.Body.Close()
	if updated.UpCnxState == nil || *updated.UpCnxState != gen.ACTIVATED {
		t.Fatalf("upCnxState after modify = %v, want ACTIVATED", updated.UpCnxState)
	}
	// The real UPF modified the SAME session (downlink activated) —
	// still exactly one session, driven by replica B over N4.
	if n := upfSessions(); n != 1 {
		t.Fatalf("UPF session count = %d after replica-B modify, want 1", n)
	}

	// --- 4. Release on replica B → the real UPF deletes the session. ---
	relResp, err := http.Post("http://"+smfB.SBIAddr()+"/nsmf-pdusession/v1/sm-contexts/"+ref+"/release", "application/json", nil)
	if err != nil {
		t.Fatalf("POST release: %v", err)
	}
	_ = relResp.Body.Close()
	if relResp.StatusCode != http.StatusNoContent {
		t.Fatalf("POST release: status %d, want 204", relResp.StatusCode)
	}
	if n := upfSessions(); n != 0 {
		t.Fatalf("UPF session count = %d after release, want 0 (replica B must tear the UPF session down over N4)", n)
	}
}
