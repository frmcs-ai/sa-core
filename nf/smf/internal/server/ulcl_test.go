// Copyright (c) 2026 MakeMyTechnology. All rights reserved.

// ULCL orchestration tests (ulcl.go) over TWO real UDP fake UPFs and
// the real internal/n4 client — the full N4 chain: a policy decision
// whose PCC rule routes to a configured DNAI inserts the classifier
// (three pinned N4 interactions across the two UPFs), removal tears
// both legs down, NO N1 is ever sent (TS 23.501 §5.6.4.2: "The UE is
// unaware of the traffic diversion by the UL CL"), and both recovery
// sweeps (anchor restart, local-PSA restart) restore the topology
// from the persisted SM context.
package server

import (
	"bytes"
	"context"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	pfcp "github.com/makemytechnology/mmt-studio-core/codecs/gen/pfcp"
	common "github.com/makemytechnology/mmt-studio-core/codecs/gen/sbi/common"
	npcf "github.com/makemytechnology/mmt-studio-core/codecs/gen/sbi/npcf_smpolicycontrol"
	"github.com/makemytechnology/mmt-studio-core/nf/smf/internal/n4"
	pfcprt "github.com/makemytechnology/pfcpgen/pkg/runtime"
)

// udpUPF is a minimal PFCP responder (association + session
// establishment/modification/deletion) recording every decoded
// session-level request. CH=1 Create PDRs — at establishment AND
// inside modifications — get UP-allocated F-TEIDs from teidBase.
type udpUPF struct {
	conn     *net.UDPConn
	teidBase uint32
	seidBase uint64

	mu            sync.Mutex
	nextTEID      uint32
	nextSEID      uint64
	establishes   []pfcp.SessionEstablishmentRequest
	modifications []pfcp.SessionModificationRequest
	deletions     []uint64
}

func startUDPUPF(t *testing.T, teidBase uint32, seidBase uint64) (*udpUPF, string) {
	t.Helper()
	conn, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatalf("udpUPF listen: %v", err)
	}
	u := &udpUPF{conn: conn, teidBase: teidBase, seidBase: seidBase}
	go u.serve()
	t.Cleanup(func() { _ = conn.Close() })
	return u, conn.LocalAddr().String()
}

func (u *udpUPF) allocTEID() uint32 {
	u.nextTEID++
	return u.teidBase + u.nextTEID
}

func (u *udpUPF) createdPDRs(pdrs []pfcp.CreatePDR) []pfcp.CreatedPDR {
	var out []pfcp.CreatedPDR
	for i := range pdrs {
		if pdrs[i].PDI.FTEID != nil && pdrs[i].PDI.FTEID.CH {
			out = append(out, pfcp.CreatedPDR{
				PDRID: pdrs[i].PDRID,
				FTEID: &pfcprt.FTEID{TEID: u.allocTEID(), IPv4: net.ParseIP("127.0.0.1")},
			})
		}
	}
	return out
}

func (u *udpUPF) serve() {
	nodeID := pfcprt.NodeID{Type: 0, IPv4: net.ParseIP("127.0.0.1")}
	rts := pfcp.RecoveryTimeStamp{Value: 1}
	buf := make([]byte, 65536)
	for {
		n, raddr, err := u.conn.ReadFromUDP(buf)
		if err != nil {
			return
		}
		msg, err := pfcp.DecodePFCPMessage(buf[:n])
		if err != nil {
			continue
		}
		var out []byte
		switch m := msg.(type) {
		case *pfcp.AssociationSetupRequest:
			resp := &pfcp.AssociationSetupResponse{
				SequenceNumber: m.SequenceNumber, NodeID: nodeID,
				Cause: pfcp.Cause{Value: pfcp.CauseRequestAccepted}, RecoveryTimeStamp: rts,
			}
			out, _ = resp.Encode()
		case *pfcp.HeartbeatRequest:
			resp := &pfcp.HeartbeatResponse{SequenceNumber: m.SequenceNumber, RecoveryTimeStamp: rts}
			out, _ = resp.Encode()
		case *pfcp.SessionEstablishmentRequest:
			u.mu.Lock()
			u.establishes = append(u.establishes, *m)
			u.nextSEID++
			resp := &pfcp.SessionEstablishmentResponse{
				SEID: m.CPFSEID.SEID, SequenceNumber: m.SequenceNumber, NodeID: nodeID,
				Cause:      pfcp.Cause{Value: pfcp.CauseRequestAccepted},
				UPFSEID:    &pfcprt.FSEID{SEID: u.seidBase + u.nextSEID, IPv4: net.ParseIP("127.0.0.1")},
				CreatedPDR: u.createdPDRs(m.CreatePDR),
			}
			u.mu.Unlock()
			out, _ = resp.Encode()
		case *pfcp.SessionModificationRequest:
			u.mu.Lock()
			u.modifications = append(u.modifications, *m)
			resp := &pfcp.SessionModificationResponse{
				SEID: m.SEID, SequenceNumber: m.SequenceNumber,
				Cause:      pfcp.Cause{Value: pfcp.CauseRequestAccepted},
				CreatedPDR: u.createdPDRs(m.CreatePDR),
			}
			u.mu.Unlock()
			out, _ = resp.Encode()
		case *pfcp.SessionDeletionRequest:
			u.mu.Lock()
			u.deletions = append(u.deletions, m.SEID)
			u.mu.Unlock()
			resp := &pfcp.SessionDeletionResponse{
				SEID: m.SEID, SequenceNumber: m.SequenceNumber,
				Cause: pfcp.Cause{Value: pfcp.CauseRequestAccepted},
			}
			out, _ = resp.Encode()
		default:
			continue
		}
		_, _ = u.conn.WriteToUDP(out, raddr)
	}
}

func (u *udpUPF) mods() []pfcp.SessionModificationRequest {
	u.mu.Lock()
	defer u.mu.Unlock()
	return append([]pfcp.SessionModificationRequest(nil), u.modifications...)
}

func (u *udpUPF) ests() []pfcp.SessionEstablishmentRequest {
	u.mu.Lock()
	defer u.mu.Unlock()
	return append([]pfcp.SessionEstablishmentRequest(nil), u.establishes...)
}

func (u *udpUPF) dels() []uint64 {
	u.mu.Lock()
	defer u.mu.Unlock()
	return append([]uint64(nil), u.deletions...)
}

func startN4Client(t *testing.T, upfAddr string) *n4.Client {
	t.Helper()
	c, err := n4.New(n4.Config{
		UPFAddr:            upfAddr,
		NodeID:             "127.0.0.1",
		RetransmitInterval: time.Second,
		MaxRetries:         2,
	})
	if err != nil {
		t.Fatalf("n4.New: %v", err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := c.Start(ctx); err != nil {
		t.Fatalf("n4.Start: %v", err)
	}
	t.Cleanup(func() { _ = c.Stop(context.Background()) })
	return c
}

// ulclRig wires real n4 clients against two UDP fakes: the anchor and
// one local PSA at DNAI "edge-1".
type ulclRig struct {
	h          *Handlers
	st         *fakeState
	amf        *fakeAMF
	anchor     *udpUPF
	psa        *udpUPF
	anchorAddr string
	psaAddr    string
}

const testDNAI = "edge-1"

func newULCLRig(t *testing.T) *ulclRig {
	t.Helper()
	anchor, anchorAddr := startUDPUPF(t, 0x1000, 0xA000)
	psa, psaAddr := startUDPUPF(t, 0x2000, 0xB000)
	anchorCli := startN4Client(t, anchorAddr)
	psaCli := startN4Client(t, psaAddr)

	r := &ulclRig{
		st: newFakeState(), amf: &fakeAMF{},
		anchor: anchor, psa: psa,
		anchorAddr: anchorAddr, psaAddr: psaAddr,
	}
	r.h = New(Config{N4Peer: anchorAddr, DefaultQFI: 1}, r.st, &fakeIPAM{}, anchorCli, &fakePCF{}, r.amf, nil).
		WithLocalPSAs(map[string]LocalPSA{
			testDNAI: {DNAI: testDNAI, N4Addr: psaAddr, NetworkInstance: "edge-dn", Client: psaCli},
		})
	return r
}

// seed puts an ACTIVATED SM context into the fake UDSF (mirrors
// rig.seed — the ulclRig swaps the fake N4 client for real ones).
func (r *ulclRig) seed(t *testing.T, mutate func(*SMContext)) {
	t.Helper()
	smCtx := &SMContext{
		Ref: testRef, SUPI: testSUPI, PDUSessionID: testPSI,
		DNN: "internet", UEIPv4: "10.45.0.1",
		CPSEID: 1, UPSEID: 2, N3TEID: 3, N3Addr: "127.0.0.1",
		SMPolicyID: "pol-1", PTI: 1, UpCnxState: "ACTIVATED",
		AmbrUplink: "200 Mbps", AmbrDownlink: "1 Gbps",
		FiveQI: 9, ARPLevel: 8, DefaultQFI: 1, Created: time.Now().UTC(),
	}
	if mutate != nil {
		mutate(smCtx)
	}
	if err := r.h.persist(context.Background(), smCtx); err != nil {
		t.Fatalf("seed: %v", err)
	}
}

func (r *ulclRig) loadCtx(t *testing.T) *SMContext {
	t.Helper()
	smCtx, err := r.h.load(context.Background(), testRef)
	if err != nil {
		t.Fatalf("load: %v", err)
	}
	return smCtx
}

const ulclULDesc = "permit in ip from any to 10.60.0.0/24"

// routingDecision builds a decision carrying one routing-only PCC rule
// toward the given DNAI (refTcData → traffContDecs.routeToLocs).
func routingDecision(dnai string) *npcf.SmPolicyDecision {
	desc := ulclULDesc
	prec := common.Uinteger(120)
	tcRefs := []string{"tc-edge"}
	flows := []npcf.FlowInformation{{FlowDescription: &desc}}
	profID := "edge-profile"
	locs := []common.RouteToLocation{{Dnai: common.Dnai(dnai), RouteProfId: &profID}}
	rules := map[string]*npcf.PccRule{
		"edge-rule": {PccRuleId: "edge-rule", Precedence: &prec, FlowInfos: &flows, RefTcData: &tcRefs},
	}
	tcs := map[string]*npcf.TrafficControlData{
		"tc-edge": {TcId: "tc-edge", RouteToLocs: &locs},
	}
	return &npcf.SmPolicyDecision{PccRules: &rules, TraffContDecs: &tcs}
}

// removalDecision signals the rule + tc removal via NULL map entries
// (TS 29.512 §4.2.6.2.2).
func removalDecision() *npcf.SmPolicyDecision {
	rules := map[string]*npcf.PccRule{"edge-rule": nil}
	tcs := map[string]*npcf.TrafficControlData{"tc-edge": nil}
	return &npcf.SmPolicyDecision{PccRules: &rules, TraffContDecs: &tcs}
}

// postNotify drives SmPolicyUpdateNotify with the given decision.
func (r *ulclRig) postNotify(t *testing.T, d *npcf.SmPolicyDecision) *httptest.ResponseRecorder {
	t.Helper()
	body, _ := json.Marshal(map[string]any{"smPolicyDecision": d})
	req := httptest.NewRequest(http.MethodPost, "/sm-policy/"+testRef+"/update", bytes.NewReader(body))
	rec := httptest.NewRecorder()
	NotificationRouter(r.h).ServeHTTP(rec, req)
	return rec
}

func TestULCL_InsertTwoLegs_NoN1(t *testing.T) {
	r := newULCLRig(t)
	r.seed(t, nil) // ACTIVATED single-anchor session, UPSEID 2

	rec := r.postNotify(t, routingDecision(testDNAI))
	if rec.Code != http.StatusNoContent {
		t.Fatalf("notify status = %d (body %s), want 204", rec.Code, rec.Body.String())
	}

	// TS 23.501 §5.6.4.2: the UE is unaware — NO N1 SM message left
	// the SMF for a routing-only decision.
	if len(r.amf.n1s) != 0 {
		t.Fatalf("ULCL insertion sent %d N1 message(s); must send none (TS 23.501 §5.6.4.2)", len(r.amf.n1s))
	}

	// --- anchor leg 1: DL-from-PSA2 PDR with CH=1, FAR 2 reuse ---
	mods := r.anchor.mods()
	if len(mods) != 2 {
		t.Fatalf("anchor modifications = %d, want 2 (DL PDR alloc, then breakout leg)", len(mods))
	}
	dl := mods[0]
	if dl.SEID != 2 {
		t.Fatalf("anchor DL modification SEID = %d, want the session's UP-SEID 2", dl.SEID)
	}
	if len(dl.CreatePDR) != 1 || dl.CreatePDR[0].PDRID.Value != 301 {
		t.Fatalf("anchor DL Create PDR = %+v, want PDR 301", dl.CreatePDR)
	}
	if dl.CreatePDR[0].PDI.SourceInterface.Value != pfcp.SourceInterfaceCore ||
		dl.CreatePDR[0].PDI.FTEID == nil || !dl.CreatePDR[0].PDI.FTEID.CH {
		t.Fatalf("anchor DL PDR PDI = %+v, want CORE + CH=1", dl.CreatePDR[0].PDI)
	}
	if dl.CreatePDR[0].FARID.Value != 2 {
		t.Fatalf("anchor DL PDR FAR = %d, want the session DL FAR 2", dl.CreatePDR[0].FARID.Value)
	}
	ulclN9 := uint32(0x1001) // first allocation from the anchor fake

	// --- PSA2 leg: establishment with DL FAR toward the ULCL N9 ---
	ests := r.psa.ests()
	if len(ests) != 1 {
		t.Fatalf("psa establishments = %d, want 1", len(ests))
	}
	psaEst := ests[0]
	if psaEst.UserID == nil || psaEst.UserID.SUPI != "001010000000001" {
		t.Fatalf("psa UserID = %+v, want the anchor session's IMSI", psaEst.UserID)
	}
	if string(psaEst.CreatePDR[0].PDI.NetworkInstance.Value) != "edge-dn" {
		t.Fatalf("psa network instance = %q, want the configured edge-dn",
			psaEst.CreatePDR[0].PDI.NetworkInstance.Value)
	}
	var psaDLFAR *pfcp.CreateFAR
	for i := range psaEst.CreateFAR {
		if psaEst.CreateFAR[i].FARID.Value == 2 {
			psaDLFAR = &psaEst.CreateFAR[i]
		}
	}
	if psaDLFAR == nil || psaDLFAR.ForwardingParameters.OuterHeaderCreation == nil ||
		psaDLFAR.ForwardingParameters.OuterHeaderCreation.TEID != ulclN9 {
		t.Fatalf("psa DL FAR = %+v, want OHC toward the anchor's N9 TEID %#x", psaDLFAR, ulclN9)
	}
	psaN9 := uint32(0x2001) // first allocation from the PSA fake

	// --- anchor leg 2: SDF-filtered breakout PDR + FAR toward PSA2 ---
	ul := mods[1]
	if len(ul.CreateFAR) != 1 || len(ul.CreatePDR) != 1 {
		t.Fatalf("anchor breakout modification = FAR %d / PDR %d, want 1/1", len(ul.CreateFAR), len(ul.CreatePDR))
	}
	bf := ul.CreateFAR[0]
	if bf.FARID.Value != 16 || bf.ApplyAction.FORW != 1 ||
		bf.ForwardingParameters.OuterHeaderCreation == nil ||
		bf.ForwardingParameters.OuterHeaderCreation.TEID != psaN9 {
		t.Fatalf("anchor breakout FAR = %+v, want FAR 16 FORW + OHC toward PSA2 N9 %#x", bf, psaN9)
	}
	bp := ul.CreatePDR[0]
	if bp.PDRID.Value != 300 || bp.Precedence.Value != 120 ||
		len(bp.PDI.SDFFilter) != 1 || bp.PDI.SDFFilter[0].FlowDescription != ulclULDesc {
		t.Fatalf("anchor breakout PDR = %+v, want PDR 300 prec=120 SDF=%q", bp, ulclULDesc)
	}

	// --- persisted topology (the failover/recovery contract) ---
	smCtx := r.loadCtx(t)
	if len(smCtx.ULCLs) != 1 {
		t.Fatalf("persisted ULCLs = %d, want 1", len(smCtx.ULCLs))
	}
	b := smCtx.ULCLs[0]
	if b.PCCRuleID != "edge-rule" || b.DNAI != testDNAI || b.PSAN4Addr != r.psaAddr ||
		b.ULPDRID != 300 || b.DLPDRID != 301 || b.FARID != 16 ||
		b.ULCLN9TEID != ulclN9 || b.PSAN9TEID != psaN9 || b.PSAUPSEID != 0xB001 {
		t.Fatalf("persisted binding wrong: %+v", b)
	}
	// Routing-only rule must NOT have become a dedicated QoS flow.
	if len(smCtx.Flows) != 0 {
		t.Fatalf("routing-only rule bound %d QoS flow(s); want 0", len(smCtx.Flows))
	}

	// --- removal: NULL entries tear both legs down, still no N1 ---
	rec = r.postNotify(t, removalDecision())
	if rec.Code != http.StatusNoContent {
		t.Fatalf("removal notify status = %d, want 204", rec.Code)
	}
	if len(r.amf.n1s) != 0 {
		t.Fatalf("ULCL removal sent N1; must send none (TS 23.501 §5.6.4.2)")
	}
	mods = r.anchor.mods()
	last := mods[len(mods)-1]
	if len(last.RemovePDR) != 2 || last.RemovePDR[0].PDRID.Value != 300 || last.RemovePDR[1].PDRID.Value != 301 ||
		len(last.RemoveFAR) != 1 || last.RemoveFAR[0].FARID.Value != 16 {
		t.Fatalf("anchor removal = %+v, want Remove PDR [300 301] + Remove FAR [16] (TS 29.244 §5.17.2)", last)
	}
	if dels := r.psa.dels(); len(dels) != 1 || dels[0] != 0xB001 {
		t.Fatalf("psa deletions = %v, want [0xB001]", dels)
	}
	if smCtx = r.loadCtx(t); len(smCtx.ULCLs) != 0 {
		t.Fatalf("persisted ULCLs after removal = %d, want 0", len(smCtx.ULCLs))
	}
}

func TestULCL_ReleaseTearsDownLocalPSA(t *testing.T) {
	r := newULCLRig(t)
	r.seed(t, nil)
	if rec := r.postNotify(t, routingDecision(testDNAI)); rec.Code != http.StatusNoContent {
		t.Fatalf("notify status = %d", rec.Code)
	}

	req := httptest.NewRequest(http.MethodPost, "/sm-contexts/"+testRef+"/release", nil)
	rec := httptest.NewRecorder()
	Router(r.h).ServeHTTP(rec, req)
	if rec.Code != http.StatusNoContent {
		t.Fatalf("release status = %d, want 204", rec.Code)
	}
	// The local PSA's session dies with the release; the anchor session
	// is deleted wholesale (its classifier rules die with it).
	if dels := r.psa.dels(); len(dels) != 1 || dels[0] != 0xB001 {
		t.Fatalf("psa deletions = %v, want [0xB001]", dels)
	}
	if dels := r.anchor.dels(); len(dels) != 1 {
		t.Fatalf("anchor deletions = %v, want the session deletion", dels)
	}
}

func TestULCL_RecoveryRestoresBothLegs(t *testing.T) {
	r := newULCLRig(t)
	r.seed(t, func(c *SMContext) {
		c.GnbAddr, c.GnbTEID = "127.0.0.1", 0x77 // ACTIVATED with a live gNB tunnel
	})
	if rec := r.postNotify(t, routingDecision(testDNAI)); rec.Code != http.StatusNoContent {
		t.Fatalf("notify status = %d", rec.Code)
	}
	ctx := context.Background()
	r.h.indexAdd(ctx, testRef) // establishment normally writes the anchor index

	// --- anchor restart: RestoreN4Sessions re-creates the default
	// session AND the anchor-side ULCL rules with CP-PROVIDED F-TEIDs.
	if err := r.h.RestoreN4Sessions(ctx); err != nil {
		t.Fatalf("RestoreN4Sessions: %v", err)
	}
	ests := r.anchor.ests()
	if len(ests) != 1 {
		t.Fatalf("anchor establishments = %d, want 1 (the restore)", len(ests))
	}
	if f := ests[0].CreatePDR[0].PDI.FTEID; f == nil || f.CH || f.TEID != 3 {
		t.Fatalf("restore UL PDI F-TEID = %+v, want CP-provided N3 TEID 3", f)
	}
	mods := r.anchor.mods()
	// mods: [insert-DL, insert-UL, restore-DL, restore-UL] (+ the
	// downlink re-activation Update FAR).
	var restoreDL, restoreUL *pfcp.SessionModificationRequest
	for i := range mods[2:] {
		m := &mods[2+i]
		if len(m.CreatePDR) == 1 && m.CreatePDR[0].PDRID.Value == 301 {
			restoreDL = m
		}
		if len(m.CreatePDR) == 1 && m.CreatePDR[0].PDRID.Value == 300 {
			restoreUL = m
		}
	}
	if restoreDL == nil || restoreDL.CreatePDR[0].PDI.FTEID.CH || restoreDL.CreatePDR[0].PDI.FTEID.TEID != 0x1001 {
		t.Fatalf("anchor restore must re-create the DL PDR with the CP-PROVIDED N9 TEID 0x1001: %+v", restoreDL)
	}
	if restoreUL == nil || restoreUL.CreateFAR[0].ForwardingParameters.OuterHeaderCreation.TEID != 0x2001 {
		t.Fatalf("anchor restore must re-create the breakout FAR toward the persisted PSA2 N9 0x2001: %+v", restoreUL)
	}

	// --- local PSA restart: RestoreLocalPSASessions re-establishes
	// the PSA2 session with the SAME (CP-provided) N9 endpoint.
	if err := r.h.RestoreLocalPSASessions(ctx, r.psaAddr); err != nil {
		t.Fatalf("RestoreLocalPSASessions: %v", err)
	}
	psaEsts := r.psa.ests()
	if len(psaEsts) != 2 {
		t.Fatalf("psa establishments = %d, want 2 (insert + restore)", len(psaEsts))
	}
	rest := psaEsts[1]
	if f := rest.CreatePDR[0].PDI.FTEID; f == nil || f.CH || f.TEID != 0x2001 {
		t.Fatalf("psa restore UL PDI F-TEID = %+v, want CP-provided N9 TEID 0x2001", f)
	}
	var dlFAR *pfcp.CreateFAR
	for i := range rest.CreateFAR {
		if rest.CreateFAR[i].FARID.Value == 2 {
			dlFAR = &rest.CreateFAR[i]
		}
	}
	if dlFAR == nil || dlFAR.ForwardingParameters.OuterHeaderCreation.TEID != 0x1001 {
		t.Fatalf("psa restore DL FAR = %+v, want OHC toward the persisted ULCL N9 0x1001", dlFAR)
	}
	// The fresh UP-SEID is persisted for later teardown by any replica.
	smCtx := r.loadCtx(t)
	if smCtx.ULCLs[0].PSAUPSEID != 0xB002 {
		t.Fatalf("persisted PSA UP-SEID = %#x, want the restarted UPF's fresh 0xB002", smCtx.ULCLs[0].PSAUPSEID)
	}
}
