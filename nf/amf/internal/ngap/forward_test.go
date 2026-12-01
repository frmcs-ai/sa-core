// Copyright (c) 2026 MakeMyTechnology. All rights reserved.

// forward_test.go — cross-pod N2 forwarding (forward.go, an
// implementation-architecture mechanism, not a 3GPP interface): two
// Servers ("pod A" / "pod B") share one in-memory Nudsf-DR (the same
// HTTP fake the gmm dispatch rig uses) so the gnb-ctx ownership
// registry is genuinely shared, and forward to each other over real
// HTTP (httptest servers mounting N2ForwardHandler). The gNB side is
// captured with the package's capConn/hoConn fakes and every relayed
// PDU is pinned by decoding the wire bytes.
package ngap

import (
	"bytes"
	"context"
	"errors"
	"net/http"
	"net/http/httptest"

	"github.com/makemytechnology/mmt-studio-core/platform/sbihttp"
	"sync"
	"testing"
	"time"

	asnruntime "github.com/makemytechnology/asn1go/pkg/runtime"
	genngap "github.com/makemytechnology/mmt-studio-core/codecs/gen/ngap"
	"github.com/makemytechnology/mmt-studio-core/nf/amf/internal/gmm"
	"github.com/makemytechnology/mmt-studio-core/nf/amf/ngap/wire"
	"github.com/makemytechnology/mmt-studio-core/platform/state"
)

// fwdMemUDSF is a minimal in-memory Nudsf-DR speaking the same wire as
// platform/state (records keyed by URL path, PUT body echoed on GET) —
// the shared-UDSF pattern from nf/amf/internal/gmm/dispatchrig_test.go.
type fwdMemUDSF struct {
	mu   sync.Mutex
	recs map[string][]byte
	srv  *httptest.Server
}

func newFwdMemUDSF(t *testing.T) *fwdMemUDSF {
	t.Helper()
	m := &fwdMemUDSF{recs: make(map[string][]byte)}
	m.srv = httptest.NewServer(sbihttp.H2C(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		m.mu.Lock()
		defer m.mu.Unlock()
		switch r.Method {
		case http.MethodPut:
			body := make([]byte, 0, 1024)
			buf := make([]byte, 4096)
			for {
				n, err := r.Body.Read(buf)
				body = append(body, buf[:n]...)
				if err != nil {
					break
				}
			}
			m.recs[r.URL.Path] = body
			w.WriteHeader(http.StatusCreated)
		case http.MethodGet:
			if body, ok := m.recs[r.URL.Path]; ok {
				w.Header().Set("Content-Type", "application/json")
				_, _ = w.Write(body)
				return
			}
			w.WriteHeader(http.StatusNotFound)
		case http.MethodDelete:
			delete(m.recs, r.URL.Path)
			w.WriteHeader(http.StatusNoContent)
		default:
			w.WriteHeader(http.StatusOK)
		}
	})))
	t.Cleanup(m.srv.Close)
	return m
}

func newFwdStore(t *testing.T, endpoint string) *GnbStore {
	t.Helper()
	sc, err := state.New(state.Config{
		Endpoint: endpoint, APIVersion: "v1",
		RequestTimeout: 2 * time.Second, DialTimeout: time.Second,
		IdleConnTimeout: 5 * time.Second,
	})
	if err != nil {
		t.Fatalf("state.New: %v", err)
	}
	if err := sc.Start(context.Background()); err != nil {
		t.Fatalf("state.Start: %v", err)
	}
	t.Cleanup(func() { _ = sc.Stop(context.Background()) })
	return NewGnbStore(sc, "amf", "gnb-ctx")
}

// fwdPod is one AMF replica in the rig: a Server bound to the shared
// GnbStore, serving its forward endpoint over a real httptest server.
type fwdPod struct {
	s    *Server
	addr string // the pod's AMF_POD_ADDR (the httptest host:port)
}

func newFwdPod(t *testing.T, store *GnbStore) *fwdPod {
	t.Helper()
	s := newTestServer()
	s.identity = AMFIdentity{
		AMFName: "test-amf",
		ServedGUAMIs: []ServedGUAMI{{
			PLMN: []byte{0x02, 0xF8, 0x39}, AMFRegionID: 0xC0, AMFSetID: 1, AMFPointer: 0,
		}},
		PLMNSupportList: []PLMNSupport{{
			PLMN: []byte{0x02, 0xF8, 0x39}, SNSSAIs: []SNSSAI{{SST: 1}},
		}},
	}
	s.store = store
	s.gnbGet = store

	mux := http.NewServeMux()
	mux.HandleFunc("POST "+ForwardPath, s.N2ForwardHandler())
	srv := httptest.NewServer(sbihttp.H2C(mux))
	t.Cleanup(srv.Close)
	addr := srv.Listener.Addr().String()
	if err := s.ConfigureForwarding(ForwardingConfig{PodAddr: addr}); err != nil {
		t.Fatalf("ConfigureForwarding: %v", err)
	}
	return &fwdPod{s: s, addr: addr}
}

// putOwned writes a gnb-ctx record advertising owner as the
// association's pod, refreshed at ts.
func putOwned(t *testing.T, store *GnbStore, gnbHex, owner string, ts time.Time, tas []SupportedTAItem) {
	t.Helper()
	err := store.Put(context.Background(), &GnbContext{
		GlobalGnbIDHex:   gnbHex,
		PLMN:             []byte{0x02, 0xF8, 0x39},
		SupportedTAs:     tas,
		OwnerAddr:        owner,
		OwnerRefreshedAt: ts,
	})
	if err != nil {
		t.Fatalf("putOwned(%s): %v", gnbHex, err)
	}
}

// --- ownership registry: NG Setup stamp + periodic refresh ---

func encodeNGSetupRequestPDU(t *testing.T, gnbID []byte) []byte {
	t.Helper()
	ranNode := genngap.GlobalRANNodeID{
		Present: genngap.GlobalRANNodeIDPresentGlobalGNBID,
		GlobalGNBID: &genngap.GlobalGNBID{
			PLMNIdentity: genngap.PLMNIdentity([]byte{0x02, 0xF8, 0x39}),
			GNBID: genngap.GNBID{
				Present: genngap.GNBIDPresentGNBID,
				GNBID:   &asnruntime.BitString{Bytes: gnbID, BitLength: uint64(len(gnbID) * 8)},
			},
		},
	}
	supported := genngap.SupportedTAList{
		genngap.SupportedTAItem{
			TAC: genngap.TAC([]byte{0x00, 0x00, 0x01}),
			BroadcastPLMNList: genngap.BroadcastPLMNList{
				genngap.BroadcastPLMNItem{
					PLMNIdentity: genngap.PLMNIdentity([]byte{0x02, 0xF8, 0x39}),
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
				Id: genngap.ProtocolIEID(genngap.IdGlobalRANNodeID), Criticality: genngap.CriticalityReject,
				Value: genngap.NGSetupRequestIEsValue{
					Present:         genngap.NGSetupRequestIEsValuePresentGlobalRANNodeID,
					GlobalRANNodeID: &ranNode,
				},
			},
			{
				Id: genngap.ProtocolIEID(genngap.IdSupportedTAList), Criticality: genngap.CriticalityReject,
				Value: genngap.NGSetupRequestIEsValue{
					Present:         genngap.NGSetupRequestIEsValuePresentSupportedTAList,
					SupportedTAList: &supported,
				},
			},
		},
	}
	inner, err := req.MarshalAPER()
	if err != nil {
		t.Fatalf("marshal NGSetupRequest: %v", err)
	}
	pdu, err := wire.Encode(&wire.Envelope{
		Type: wire.InitiatingMessage, ProcedureCode: procCodeNGSetup,
		Criticality: wire.CriticalityReject, Value: inner,
	})
	if err != nil {
		t.Fatalf("encode envelope: %v", err)
	}
	return pdu
}

// TestForward_NGSetupStampsOwnership — a successful NG Setup on a
// forwarding-configured pod writes this pod's OwnerAddr + a fresh
// OwnerRefreshedAt into the UDSF gnb-ctx record, and the periodic
// refresher re-stamps the liveness bound.
func TestForward_NGSetupStampsOwnership(t *testing.T) {
	mem := newFwdMemUDSF(t)
	store := newFwdStore(t, mem.srv.URL)
	pod := newFwdPod(t, store)
	ctx := context.Background()

	conn := &hoConn{addr: "gnb-x:1"}
	pod.s.dispatch(ctx, conn, encodeNGSetupRequestPDU(t, []byte{0xaa, 0xbb, 0xcc, 0x00}), 0)

	g, err := store.Get(ctx, "aabbcc00")
	if err != nil {
		t.Fatalf("gnb-ctx not persisted: %v", err)
	}
	if g.OwnerAddr != pod.addr {
		t.Fatalf("OwnerAddr = %q, want %q", g.OwnerAddr, pod.addr)
	}
	if g.OwnerRefreshedAt.IsZero() || time.Since(g.OwnerRefreshedAt) > time.Minute {
		t.Fatalf("OwnerRefreshedAt = %v, want fresh", g.OwnerRefreshedAt)
	}

	// Age the stamp, then run one refresher round: the owner re-stamps.
	g.OwnerRefreshedAt = time.Now().Add(-10 * time.Minute).UTC()
	if err := store.Put(ctx, g); err != nil {
		t.Fatalf("age record: %v", err)
	}
	pod.s.refreshOwnership(ctx)
	g2, err := store.Get(ctx, "aabbcc00")
	if err != nil {
		t.Fatalf("re-read: %v", err)
	}
	if time.Since(g2.OwnerRefreshedAt) > time.Minute {
		t.Fatalf("refresher did not re-stamp: %v", g2.OwnerRefreshedAt)
	}
	if !g2.OwnerFresh(time.Now(), 45*time.Second) {
		t.Fatal("record not fresh after refresh")
	}
}

// TestForward_NGSetupUnconfigured_NoOwnerStamp — with forwarding
// unconfigured the persisted record carries no ownership fields
// (legacy record shape).
func TestForward_NGSetupUnconfigured_NoOwnerStamp(t *testing.T) {
	mem := newFwdMemUDSF(t)
	store := newFwdStore(t, mem.srv.URL)
	s := newTestServer()
	s.identity = AMFIdentity{
		AMFName:      "test-amf",
		ServedGUAMIs: []ServedGUAMI{{PLMN: []byte{0x02, 0xF8, 0x39}, AMFRegionID: 1, AMFSetID: 1}},
		PLMNSupportList: []PLMNSupport{{
			PLMN: []byte{0x02, 0xF8, 0x39}, SNSSAIs: []SNSSAI{{SST: 1}},
		}},
	}
	s.store = store
	s.gnbGet = store

	ctx := context.Background()
	s.dispatch(ctx, &hoConn{addr: "gnb-x:1"}, encodeNGSetupRequestPDU(t, []byte{0xaa, 0xbb, 0xcc, 0x00}), 0)
	g, err := store.Get(ctx, "aabbcc00")
	if err != nil {
		t.Fatalf("gnb-ctx not persisted: %v", err)
	}
	if g.OwnerAddr != "" || !g.OwnerRefreshedAt.IsZero() {
		t.Fatalf("legacy record gained ownership fields: %q / %v", g.OwnerAddr, g.OwnerRefreshedAt)
	}
}

// --- forwarded downlink NAS ---

// TestForward_DownlinkNAS_CrossPod_BytePinned — the gNB (and the UE's
// live binding) live on pod A; pod B initiates the downlink. The PDU
// arriving on A's connection is byte-identical to what a local send
// would have produced, on the UE's bound stream.
func TestForward_DownlinkNAS_CrossPod_BytePinned(t *testing.T) {
	mem := newFwdMemUDSF(t)
	store := newFwdStore(t, mem.srv.URL)
	podA := newFwdPod(t, store)
	podB := newFwdPod(t, store)

	const gnbHex = "aabbcc00"
	const amfID, ranID = int64(0x77), int64(0x99)
	connA := &hoConn{addr: "gnb-a:1"}
	podA.s.rememberGnb(connA.addr, gnbHex)
	podA.s.rememberGnbConn(connA, 1, &GnbContext{GlobalGnbIDHex: gnbHex})
	podA.s.rememberUEConn(amfID, connA, 5)
	putOwned(t, store, gnbHex, podA.addr, time.Now().UTC(), nil)

	nas := []byte{0x7e, 0x00, 0x54, 0x01}
	if err := podB.s.SendDownlinkNAS(gnbHex, amfID, ranID, nas); err != nil {
		t.Fatalf("SendDownlinkNAS via pod B: %v", err)
	}

	connA.mu.Lock()
	defer connA.mu.Unlock()
	if len(connA.sent) != 1 {
		t.Fatalf("pod A conn got %d PDUs, want 1", len(connA.sent))
	}
	want, err := encodeDownlinkNASTransport(amfID, ranID, nas)
	if err != nil {
		t.Fatalf("encode reference PDU: %v", err)
	}
	if !bytes.Equal(connA.sent[0], want) {
		t.Fatalf("forwarded PDU differs from the local-send encoding:\n got % x\nwant % x", connA.sent[0], want)
	}
	if connA.stream != 5 {
		t.Fatalf("forwarded PDU on stream %d, want the UE's bound stream 5", connA.stream)
	}
}

// TestForward_DownlinkNAS_UnconfiguredStaysLocalOnly — pin the legacy
// behavior: without ConfigureForwarding a pod with no local binding
// answers ErrNoUEConn even when a fresh owner is advertised in UDSF.
func TestForward_DownlinkNAS_UnconfiguredStaysLocalOnly(t *testing.T) {
	mem := newFwdMemUDSF(t)
	store := newFwdStore(t, mem.srv.URL)
	podA := newFwdPod(t, store)

	const gnbHex = "aabbcc00"
	connA := &hoConn{addr: "gnb-a:1"}
	podA.s.rememberGnb(connA.addr, gnbHex)
	podA.s.rememberGnbConn(connA, 1, &GnbContext{GlobalGnbIDHex: gnbHex})
	podA.s.rememberUEConn(0x77, connA, 5)
	putOwned(t, store, gnbHex, podA.addr, time.Now().UTC(), nil)

	legacy := newTestServer() // forwarding NOT configured
	legacy.store = store
	legacy.gnbGet = store
	err := legacy.SendDownlinkNAS(gnbHex, 0x77, 0x99, []byte{0x7e, 0x00})
	if !errors.Is(err, ErrNoUEConn) {
		t.Fatalf("unconfigured pod: err = %v, want ErrNoUEConn", err)
	}
	connA.mu.Lock()
	defer connA.mu.Unlock()
	if len(connA.sent) != 0 {
		t.Fatal("unconfigured pod still reached the peer's association")
	}
}

// TestForward_DeliverN1N2_PeerIdleUE_MapsToNoUEConn — the owner pod
// holds the gNB association but no live UE binding (CM-IDLE): the
// forward answers 409 and the sender surfaces the legacy ErrNoUEConn
// so namfcomm's paging fallback runs unchanged.
func TestForward_DeliverN1N2_PeerIdleUE_MapsToNoUEConn(t *testing.T) {
	mem := newFwdMemUDSF(t)
	store := newFwdStore(t, mem.srv.URL)
	podA := newFwdPod(t, store)
	podB := newFwdPod(t, store)

	const gnbHex = "aabbcc00"
	connA := &hoConn{addr: "gnb-a:1"}
	podA.s.rememberGnb(connA.addr, gnbHex)
	podA.s.rememberGnbConn(connA, 1, &GnbContext{GlobalGnbIDHex: gnbHex})
	// No rememberUEConn on pod A — the UE is CM-IDLE there.
	putOwned(t, store, gnbHex, podA.addr, time.Now().UTC(), nil)

	err := podB.s.DeliverN1N2(N1N2{
		AMFUENGAPID: 0x77, RANUENGAPID: 0x99,
		GNBGlobalIDHex: gnbHex,
		N1:             []byte{0x2e, 0x05, 0x01, 0xc2},
	})
	if !errors.Is(err, ErrNoUEConn) {
		t.Fatalf("err = %v, want ErrNoUEConn (409 mapping)", err)
	}
	connA.mu.Lock()
	defer connA.mu.Unlock()
	if len(connA.sent) != 0 {
		t.Fatal("PDU written to the gNB despite the UE being CM-IDLE on the owner")
	}
}

// --- forwarded paging ---

// TestForward_Paging_CrossPod — the idle UE's origin gNB is associated
// with pod A; the N1N2 (and thus the paging trigger) lands on pod B.
// The Paging PDU is forwarded to A and byte-matches B's encoding.
func TestForward_Paging_CrossPod(t *testing.T) {
	mem := newFwdMemUDSF(t)
	store := newFwdStore(t, mem.srv.URL)
	podA := newFwdPod(t, store)
	podB := newFwdPod(t, store)

	const gnbHex = "aabbcc00"
	tac := []byte{0x00, 0x00, 0x01}
	tas := []SupportedTAItem{{TAC: tac, BroadcastPLMNs: [][]byte{{0x02, 0xF8, 0x39}}}}
	connA := &hoConn{addr: "gnb-a:1"}
	podA.s.rememberGnb(connA.addr, gnbHex)
	podA.s.rememberGnbConn(connA, 1, &GnbContext{GlobalGnbIDHex: gnbHex, SupportedTAs: tas})
	putOwned(t, store, gnbHex, podA.addr, time.Now().UTC(), tas)

	tmsi := []byte{1, 2, 3, 4}
	n, err := podB.s.PageIdleUE(context.Background(), gnbHex, tmsi)
	if err != nil {
		t.Fatalf("PageIdleUE via pod B: %v", err)
	}
	if n != 1 {
		t.Fatalf("paged %d gNBs, want 1 (the forwarded origin gNB)", n)
	}
	want, err := podB.s.encodePaging(PageParams{FiveGTMSI: tmsi, PLMN: []byte{0x02, 0xF8, 0x39}, TAC: tac})
	if err != nil {
		t.Fatalf("encode reference Paging: %v", err)
	}
	connA.mu.Lock()
	defer connA.mu.Unlock()
	if len(connA.sent) != 1 || !bytes.Equal(connA.sent[0], want) {
		t.Fatalf("forwarded Paging mismatch (%d PDUs)", len(connA.sent))
	}
}

// --- cross-pod handover ---

// fwdHORig — source gNB on pod A, target gNB on pod B, ONE handover
// dispatcher shared by both pods. The shared fake models exactly what
// the real gmm.Dispatcher provides through UDSF: its Dispatch* entry
// points are keyed by AMF-UE-NGAP-ID against shared records, so
// whichever pod an NGAP message lands on continues the same per-UE
// FSM (the pure-FSM resume itself is proven by
// gmm.TestHandover_SurvivesPodRestart).
type fwdHORig struct {
	podA, podB     *fwdPod
	source, target *hoConn
	disp           *fakeHODispatcher
	store          *GnbStore
}

func newFwdHORig(t *testing.T) *fwdHORig {
	t.Helper()
	mem := newFwdMemUDSF(t)
	store := newFwdStore(t, mem.srv.URL)
	podA := newFwdPod(t, store)
	podB := newFwdPod(t, store)

	source := &hoConn{addr: "source-gnb:1"}
	target := &hoConn{addr: "target-gnb:1"}
	podA.s.rememberGnb(source.addr, hoSourceHex)
	podA.s.rememberGnbConn(source, 1, &GnbContext{GlobalGnbIDHex: hoSourceHex})
	podB.s.rememberGnb(target.addr, hoTargetHex)
	podB.s.rememberGnbConn(target, 2, &GnbContext{GlobalGnbIDHex: hoTargetHex})

	now := time.Now().UTC()
	putOwned(t, store, hoSourceHex, podA.addr, now, nil)
	putOwned(t, store, hoTargetHex, podB.addr, now, nil)

	disp := &fakeHODispatcher{
		requiredResult: &gmm.HandoverRequiredResult{
			UEAggregateMaximumBitRateUL: 100_000_000,
			UEAggregateMaximumBitRateDL: 500_000_000,
			NCC:                         1,
			NH:                          bytes.Repeat([]byte{0x5a}, 32),
			Sessions: []gmm.HOSessionInfo{{
				PDUSessionID: hoPSI, SST: 1, SD: []byte{0x01, 0x02, 0x03},
				Transfer: []byte{0xa1, 0xa2, 0xa3},
			}},
			IntAlgID: 2, EncAlgID: 1,
		},
		peer: &gmm.HandoverPeerInfo{
			Phase:             gmm.HOPhaseExecuting,
			SourceGnbIDHex:    hoSourceHex,
			SourceRANUENGAPID: hoSourceRanID,
			TargetGnbIDHex:    hoTargetHex,
			TargetRANUENGAPID: hoTargetRanID,
		},
	}
	podA.s.hoDisp = disp
	podB.s.hoDisp = disp
	return &fwdHORig{podA: podA, podB: podB, source: source, target: target, disp: disp, store: store}
}

// TestForward_Handover_CrossPod — the previously rejected topology:
// HANDOVER REQUIRED arrives on pod A (source's owner) for a target gNB
// associated with pod B. The HANDOVER REQUEST is forwarded to B; the
// target's ACKNOWLEDGE lands on B, whose dispatch continues the same
// (shared-state) handover FSM and the HANDOVER COMMAND is forwarded
// back to the source on A; NOTIFY on B rebinds the UE there and the
// source release is forwarded to A; the source's RELEASE COMPLETE on A
// closes the handover and drops A's stale UE binding.
func TestForward_Handover_CrossPod(t *testing.T) {
	rig := newFwdHORig(t)
	ctx := context.Background()

	// Pod A holds the UE's pre-handover binding (source association).
	rig.podA.s.rememberUEConn(hoAMFID, rig.source, 1)

	// Step 1 — HANDOVER REQUIRED on pod A: target is remote ⇒ the
	// HANDOVER REQUEST must arrive on pod B's target association.
	rig.podA.s.dispatch(ctx, rig.source, encodeHandoverRequiredPDU(t, []byte{0xdd, 0xee, 0xff, 0x00}), 1)
	if rig.disp.gotRequired.amfID != hoAMFID || rig.disp.gotRequired.target != hoTargetHex {
		t.Fatalf("HandoverRequired not dispatched: %+v", rig.disp.gotRequired)
	}
	env := rig.target.lastEnvelope(t)
	if env.Type != wire.InitiatingMessage || env.ProcedureCode != procCodeHandoverResourceAllocation {
		t.Fatalf("target got %s code %d, want HandoverRequest", env.Type, env.ProcedureCode)
	}
	var hoReq genngap.HandoverRequest
	if err := hoReq.UnmarshalAPER(env.Value); err != nil {
		t.Fatalf("decode forwarded HandoverRequest: %v", err)
	}

	// Step 2 — HANDOVER REQUEST ACKNOWLEDGE lands on pod B (the
	// target's owner). Pod B's dispatch continues the FSM and the
	// HANDOVER COMMAND is forwarded to the source on pod A.
	rig.podB.s.dispatch(ctx, rig.target, encodeHandoverRequestAckPDU(t), 2)
	if rig.disp.gotAck.amfID != hoAMFID || rig.disp.gotAck.targetHex != hoTargetHex {
		t.Fatalf("Ack not dispatched on pod B: %+v", rig.disp.gotAck)
	}
	env = rig.source.lastEnvelope(t)
	if env.Type != wire.SuccessfulOutcome || env.ProcedureCode != procCodeHandoverPreparation {
		t.Fatalf("source got %s code %d, want HandoverCommand", env.Type, env.ProcedureCode)
	}
	var cmd genngap.HandoverCommand
	if err := cmd.UnmarshalAPER(env.Value); err != nil {
		t.Fatalf("decode forwarded HandoverCommand: %v", err)
	}
	for i := range cmd.ProtocolIEs {
		ie := &cmd.ProtocolIEs[i]
		if int64(ie.Id) == int64(genngap.IdRANUENGAPID) && int64(*ie.Value.RANUENGAPID) != hoSourceRanID {
			t.Fatalf("HandoverCommand RAN-UE-NGAP-ID = %d, want source's %d",
				int64(*ie.Value.RANUENGAPID), hoSourceRanID)
		}
	}

	// Step 3 — UPLINK RAN STATUS TRANSFER on pod A is relayed to the
	// target on pod B as DOWNLINK RAN STATUS TRANSFER.
	before := rig.target.sentCount()
	rig.podA.s.dispatch(ctx, rig.source, encodeUplinkRANStatusTransferPDU(t), 1)
	if rig.target.sentCount() != before+1 {
		t.Fatalf("RAN status not relayed cross-pod to target")
	}
	if env = rig.target.lastEnvelope(t); env.ProcedureCode != procCodeDownlinkRANStatusTransfer {
		t.Fatalf("target got code %d, want DownlinkRANStatusTransfer", env.ProcedureCode)
	}

	// Step 4 — HANDOVER NOTIFY on pod B: the UE binding moves to pod
	// B's target association, and the source's UE CONTEXT RELEASE
	// COMMAND is forwarded to pod A.
	rig.podB.s.dispatch(ctx, rig.target, encodeHandoverNotifyPDU(t), 2)
	if !rig.disp.notifyCalled {
		t.Fatal("HandoverNotify not dispatched on pod B")
	}
	if uc, ok := rig.podB.s.lookupUEConn(hoAMFID); !ok || uc.conn != rig.target {
		t.Fatal("UE binding not rebound to the target on pod B")
	}
	env = rig.source.lastEnvelope(t)
	if env.Type != wire.InitiatingMessage || env.ProcedureCode != procCodeUEContextRelease {
		t.Fatalf("source got %s code %d, want UEContextReleaseCommand", env.Type, env.ProcedureCode)
	}
	var rel genngap.UEContextReleaseCommand
	if err := rel.UnmarshalAPER(env.Value); err != nil {
		t.Fatalf("decode forwarded UEContextReleaseCommand: %v", err)
	}
	for i := range rel.ProtocolIEs {
		ie := &rel.ProtocolIEs[i]
		if int64(ie.Id) == int64(genngap.IdCause) {
			if ie.Value.Cause.RadioNetwork == nil ||
				*ie.Value.Cause.RadioNetwork != genngap.CauseRadioNetworkSuccessfulHandover {
				t.Fatalf("release cause = %+v, want successful-handover", ie.Value.Cause)
			}
		}
	}

	// Step 5 — UE CONTEXT RELEASE COMPLETE on pod A closes the handover
	// AND drops pod A's stale UE→source binding (the target rebind
	// happened on pod B; a surviving stale pointer would misroute later
	// SBI downlinks to the released source).
	rig.podA.s.dispatch(ctx, rig.source, encodeReleaseCompletePDU(t), 1)
	if !rig.disp.releasedCalled {
		t.Fatal("release complete not dispatched on pod A")
	}
	if _, ok := rig.podA.s.lookupUEConn(hoAMFID); ok {
		t.Fatal("pod A kept the stale UE→source binding after the source release")
	}
	// Same-pod semantics preserved: pod B's fresh target binding stays.
	if uc, ok := rig.podB.s.lookupUEConn(hoAMFID); !ok || uc.conn != rig.target {
		t.Fatal("pod B's target binding lost")
	}
}

// TestForward_HandoverRequired_StaleOwner — the target's registry
// owner is outside its liveness bound: the preparation is rejected
// with the pre-existing cause transport/transport-resource-unavailable
// and nothing is dispatched.
func TestForward_HandoverRequired_StaleOwner(t *testing.T) {
	rig := newFwdHORig(t)
	putOwned(t, rig.store, hoTargetHex, "10.9.9.9:8081",
		time.Now().Add(-10*time.Minute).UTC(), nil)
	// The target is not associated with pod A either.
	rig.podB.s.forgetGnb(rig.target.addr)
	rig.podB.s.forgetGnbConn(rig.target.addr)

	rig.podA.s.dispatch(context.Background(), rig.source,
		encodeHandoverRequiredPDU(t, []byte{0xdd, 0xee, 0xff, 0x00}), 1)

	if rig.disp.gotRequired.amfID != 0 {
		t.Fatal("gmm dispatched despite the stale owner")
	}
	assertTransportPrepFailure(t, rig.source.lastEnvelope(t))
}

// TestForward_HandoverRequired_FreshOwnerButUnconfigured — the record
// advertises a fresh peer owner, but THIS pod runs without forwarding
// (no AMF_POD_ADDR): the legacy reject is byte-identical.
func TestForward_HandoverRequired_FreshOwnerButUnconfigured(t *testing.T) {
	rig := newFwdHORig(t)
	legacy := newTestServer()
	legacy.identity = rig.podA.s.identity
	legacy.store = rig.store
	legacy.gnbGet = rig.store
	legacy.hoDisp = rig.disp
	source := &hoConn{addr: "legacy-source:1"}
	legacy.rememberGnb(source.addr, hoSourceHex)
	legacy.rememberGnbConn(source, 1, &GnbContext{GlobalGnbIDHex: hoSourceHex})

	legacy.dispatch(context.Background(), source,
		encodeHandoverRequiredPDU(t, []byte{0xdd, 0xee, 0xff, 0x00}), 1)

	if rig.disp.gotRequired.amfID != 0 {
		t.Fatal("gmm dispatched despite forwarding being unconfigured")
	}
	if rig.target.sentCount() != 0 {
		t.Fatal("target reached despite forwarding being unconfigured")
	}
	assertTransportPrepFailure(t, source.lastEnvelope(t))
}

// assertTransportPrepFailure pins a HANDOVER PREPARATION FAILURE with
// cause transport/transport-resource-unavailable — the unchanged
// known-but-unreachable-target reject.
func assertTransportPrepFailure(t *testing.T, env *wire.Envelope) {
	t.Helper()
	if env.Type != wire.UnsuccessfulOutcome || env.ProcedureCode != procCodeHandoverPreparation {
		t.Fatalf("got %s code %d, want HandoverPreparationFailure", env.Type, env.ProcedureCode)
	}
	var pf genngap.HandoverPreparationFailure
	if err := pf.UnmarshalAPER(env.Value); err != nil {
		t.Fatalf("decode HandoverPreparationFailure: %v", err)
	}
	for i := range pf.ProtocolIEs {
		ie := &pf.ProtocolIEs[i]
		if int64(ie.Id) == int64(genngap.IdCause) {
			if ie.Value.Cause.Transport == nil ||
				*ie.Value.Cause.Transport != genngap.CauseTransportTransportResourceUnavailable {
				t.Fatalf("cause = %+v, want transport-resource-unavailable", ie.Value.Cause)
			}
			return
		}
	}
	t.Fatal("no Cause IE in HandoverPreparationFailure")
}

// --- owner moved: re-read the registry once on 404 ---

// seqGetter scripts successive registry reads: the first answers with
// a pod that no longer owns the association, the second with the
// current owner.
type seqGetter struct {
	mu   sync.Mutex
	recs []*GnbContext
	i    int
}

func (f *seqGetter) Get(_ context.Context, _ string) (*GnbContext, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	g := f.recs[f.i]
	if f.i < len(f.recs)-1 {
		f.i++
	}
	return g, nil
}

// TestForward_OwnerMoved_ReReadOnce — the advertised owner answers 404
// (the association migrated after our registry read): the chokepoint
// re-reads the registry once and delivers via the new owner.
func TestForward_OwnerMoved_ReReadOnce(t *testing.T) {
	mem := newFwdMemUDSF(t)
	store := newFwdStore(t, mem.srv.URL)
	podA := newFwdPod(t, store) // current owner
	podC := newFwdPod(t, store) // stale advertised owner (owns nothing)
	podB := newFwdPod(t, store) // sender

	const gnbHex = "aabbcc00"
	connA := &hoConn{addr: "gnb-a:1"}
	podA.s.rememberGnb(connA.addr, gnbHex)
	podA.s.rememberGnbConn(connA, 1, &GnbContext{GlobalGnbIDHex: gnbHex})

	now := time.Now().UTC()
	podB.s.gnbGet = &seqGetter{recs: []*GnbContext{
		{GlobalGnbIDHex: gnbHex, OwnerAddr: podC.addr, OwnerRefreshedAt: now},
		{GlobalGnbIDHex: gnbHex, OwnerAddr: podA.addr, OwnerRefreshedAt: now},
	}}

	pdu := []byte{0xde, 0xad, 0xbe, 0xef}
	if err := podB.s.sendToGnb(context.Background(), gnbHex, pdu); err != nil {
		t.Fatalf("sendToGnb after owner move: %v", err)
	}
	connA.mu.Lock()
	defer connA.mu.Unlock()
	if len(connA.sent) != 1 || !bytes.Equal(connA.sent[0], pdu) {
		t.Fatalf("PDU not delivered via the re-read owner (%d PDUs)", len(connA.sent))
	}
}
