// Copyright (c) 2026 MakeMyTechnology. All rights reserved.

// QoS-flow binding tests (TS 23.503 §6.1.3.2.4): NAS QoS rules IE
// wire pins against the TS 24.501 §9.11.4.13 / §9.11.4.12 encodings,
// the N4 per-flow PDR/QER leg, T3591 supervision of the flow-creating
// MODIFICATION COMMAND, rule-removal teardown, recovery of dedicated
// flows, and the byte-identical legacy no-rule path.
package server

import (
	"bytes"
	"context"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"testing"

	nas "github.com/makemytechnology/mmt-studio-core/codecs/gen/nas"
	common "github.com/makemytechnology/mmt-studio-core/codecs/gen/sbi/common"
	"github.com/makemytechnology/mmt-studio-core/infra/timers"
	"github.com/makemytechnology/mmt-studio-core/nf/smf/internal/n4"
)

const (
	testDLDesc = "permit out 17 from 192.168.10.5 to any 5004"
	testULDesc = "permit in 17 from any to 192.168.10.5 5004"
)

// videoRuleDecision is the UpdateNotify body the PCF sends for one
// AF-derived VIDEO rule (5QI 2, GBR): the exact JSON shape pinned by
// the PCF-side test (nf/pcf pccrules_test.go) — coordinate changes.
const videoRuleDecision = `{"smPolicyDecision":{
  "pccRules":{"af-1-1-1":{
    "pccRuleId":"af-1-1-1","precedence":101,
    "flowInfos":[{"flowDescription":"` + testDLDesc + `"},{"flowDescription":"` + testULDesc + `"}],
    "refQosData":["qd-af-1-1-1"]}},
  "qosDecs":{"qd-af-1-1-1":{
    "qosId":"qd-af-1-1-1","5qi":2,
    "maxbrUl":"20 Mbps","maxbrDl":"20 Mbps","gbrUl":"20 Mbps","gbrDl":"20 Mbps"}}}}`

// postNotify drives the PCF UpdateNotify callback.
func (r *rig) postNotify(t *testing.T, body string) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(http.MethodPost,
		"/sm-policy/"+testRef+"/update", bytes.NewReader([]byte(body)))
	req.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()
	NotificationRouter(r.h).ServeHTTP(w, req)
	return w
}

// --- NAS wire pins (TS 24.501 §9.11.4.13 / §9.11.4.12) -----------------------

// wantVideoRule is the hand-encoded "create new QoS rule" entry for
// QRI/QFI 2, precedence 101, the two test flow descriptions:
//
//	octet 1     QRI = 2
//	octets 2-3  length = 35
//	octet 4     0b001<<5 | DQR 0 | 2 packet filters   = 0x22
//	filter 1 (from the DL description):
//	  0x11  direction downlink(01)<<4 | id 1
//	  0x0E  length 14
//	  0x30 0x11                          protocol id 17 (UDP)
//	  0x10 C0 A8 0A 05 FF FF FF FF       IPv4 remote 192.168.10.5/32
//	  0x40 0x13 0x8C                     single local port 5004
//	filter 2 (from the UL description):
//	  0x22  direction uplink(10)<<4 | id 2
//	  0x0E  length 14
//	  0x30 0x11                          protocol id 17
//	  0x10 C0 A8 0A 05 FF FF FF FF       IPv4 remote 192.168.10.5/32
//	  0x50 0x13 0x8C                     single remote port 5004
//	octet m+1   precedence 101 = 0x65
//	octet m+2   segregation 0 | QFI 2
var wantVideoRule = []byte{
	2, 0x00, 0x23,
	0x22,
	0x11, 0x0E, 0x30, 0x11, 0x10, 0xC0, 0xA8, 0x0A, 0x05, 0xFF, 0xFF, 0xFF, 0xFF, 0x40, 0x13, 0x8C,
	0x22, 0x0E, 0x30, 0x11, 0x10, 0xC0, 0xA8, 0x0A, 0x05, 0xFF, 0xFF, 0xFF, 0xFF, 0x50, 0x13, 0x8C,
	0x65, 0x02,
}

// wantVideoFlowDesc is the hand-encoded "create new QoS flow
// description" for QFI 2, 5QI 2, GFBR = MFBR = 20 Mbps (unit 0x07 =
// 4 Mbps multiples, value 5):
//
//	0x02        QFI 2
//	0x20        operation create (001)<<5
//	0x45        E=1 | 5 parameters
//	0x01 01 02  5QI = 2
//	0x02 03 07 00 05   GFBR uplink
//	0x03 03 07 00 05   GFBR downlink
//	0x04 03 07 00 05   MFBR uplink
//	0x05 03 07 00 05   MFBR downlink
var wantVideoFlowDesc = []byte{
	0x02, 0x20, 0x45,
	0x01, 0x01, 0x02,
	0x02, 0x03, 0x07, 0x00, 0x05,
	0x03, 0x03, 0x07, 0x00, 0x05,
	0x04, 0x03, 0x07, 0x00, 0x05,
	0x05, 0x03, 0x07, 0x00, 0x05,
}

func TestNASQoSRuleEncoding_WirePin(t *testing.T) {
	got := encodeQoSRuleCreate(2, 2, 101, false, []string{testDLDesc, testULDesc})
	if !bytes.Equal(got, wantVideoRule) {
		t.Fatalf("QoS rule encoding (TS 24.501 §9.11.4.13):\n got %x\nwant %x", got, wantVideoRule)
	}

	// Delete: length 1, op code 010, no filters/precedence/QFI.
	if got := encodeQoSRuleDelete(2); !bytes.Equal(got, []byte{2, 0, 1, 0b010 << 5}) {
		t.Fatalf("QoS rule delete encoding: %x", got)
	}

	fd, err := encodeFlowDescCreate(2, 2, "20 Mbps", "20 Mbps", "20 Mbps", "20 Mbps")
	if err != nil {
		t.Fatalf("encodeFlowDescCreate: %v", err)
	}
	if !bytes.Equal(fd, wantVideoFlowDesc) {
		t.Fatalf("QoS flow description (TS 24.501 §9.11.4.12):\n got %x\nwant %x", fd, wantVideoFlowDesc)
	}
	if got := encodeFlowDescDelete(2); !bytes.Equal(got, []byte{2, 0b010 << 5, 0}) {
		t.Fatalf("QoS flow description delete encoding: %x", got)
	}
}

// --- UpdateNotify → flow creation (N4 + NAS + T3591) -------------------------

func TestSmPolicyUpdateNotify_CreatesDedicatedFlow(t *testing.T) {
	r := newRig(t)
	r.seed(t, func(c *SMContext) { c.QERID = n4.SessionQERID })

	if w := r.postNotify(t, videoRuleDecision); w.Code != http.StatusNoContent {
		t.Fatalf("status = %d, want 204 (body: %s)", w.Code, w.Body.String())
	}

	// N4: one CreateQoSFlows with the per-flow PDR/QER shape.
	if len(r.n4c.flowCreates) != 1 || len(r.n4c.flowCreates[0]) != 1 {
		t.Fatalf("N4 flow creates = %v, want one batch with one flow", r.n4c.flowCreates)
	}
	fp := r.n4c.flowCreates[0][0]
	if fp.QFI != 2 {
		t.Fatalf("allocated QFI = %d, want 2 (lowest free in 2..63)", fp.QFI)
	}
	if fp.ULPDRID != 104 || fp.DLPDRID != 105 || fp.QERID != 2 {
		t.Fatalf("N4 IDs = (%d,%d,%d), want (104,105,2)", fp.ULPDRID, fp.DLPDRID, fp.QERID)
	}
	if fp.Precedence != 101 {
		t.Fatalf("PDR precedence = %d, want the PCC rule's 101", fp.Precedence)
	}
	if fp.MBRULKbps != 20_000 || fp.GBRDLKbps != 20_000 {
		t.Fatalf("QER rates = MBR %d / GBR %d kbps, want 20000/20000", fp.MBRULKbps, fp.GBRDLKbps)
	}
	if len(fp.ULFlowDescs) != 1 || fp.ULFlowDescs[0] != testULDesc {
		t.Fatalf("UL SDF = %v, want [%s]", fp.ULFlowDescs, testULDesc)
	}
	if len(fp.DLFlowDescs) != 1 || fp.DLFlowDescs[0] != testDLDesc {
		t.Fatalf("DL SDF = %v, want [%s]", fp.DLFlowDescs, testDLDesc)
	}

	// NAS: the MODIFICATION COMMAND carries the QoS rules IE + QoS
	// flow descriptions IE with the pinned encodings.
	if len(r.amf.n1s) != 1 {
		t.Fatalf("N1 transfers = %d, want 1", len(r.amf.n1s))
	}
	n1 := r.amf.n1s[0]
	if n1[3] != nas.MessageTypePDUSessionModificationCommand {
		t.Fatalf("message type %#x, want MODIFICATION COMMAND", n1[3])
	}
	var cmd nas.PDUSessionModificationCommand
	if err := cmd.Decode(n1[4:]); err != nil {
		t.Fatalf("decode MODIFICATION COMMAND: %v", err)
	}
	if cmd.AuthorizedQoSRules == nil || !bytes.Equal(cmd.AuthorizedQoSRules.Value, wantVideoRule) {
		t.Fatalf("Authorized QoS rules IE:\n got %x\nwant %x", ieVal(cmd.AuthorizedQoSRules), wantVideoRule)
	}
	if cmd.AuthorizedQoSFlowDescriptions == nil || !bytes.Equal(cmd.AuthorizedQoSFlowDescriptions.Value, wantVideoFlowDesc) {
		t.Fatalf("Authorized QoS flow descriptions IE:\n got %x\nwant %x",
			fdVal(cmd.AuthorizedQoSFlowDescriptions), wantVideoFlowDesc)
	}

	// T3591 supervises the flow-creating command (same machinery).
	arm := lastArm(t, r.sched)
	if arm.op.ID != TimerT3591 || arm.op.After != timers.T3591 {
		t.Fatalf("armed %q after %v, want T3591 after %v", arm.op.ID, arm.op.After, timers.T3591)
	}
	smCtx := r.loadCtx(t)
	if smCtx.PendingProc != pendingModify || !bytes.Equal(smCtx.PendingN1, n1) {
		t.Fatalf("pending N1 not persisted for T3591 retransmission")
	}

	// The rule→flow binding is persisted in the UDSF SM context.
	if len(smCtx.Flows) != 1 {
		t.Fatalf("persisted flows = %d, want 1", len(smCtx.Flows))
	}
	f := smCtx.Flows[0]
	if f.PCCRuleID != "af-1-1-1" || f.QFI != 2 || f.FiveQI != 2 ||
		f.ULPDRID != 104 || f.DLPDRID != 105 || f.QERID != 2 || f.GbrUL != "20 Mbps" {
		t.Fatalf("persisted flow = %+v", f)
	}

	// Idempotence: the same decision again changes nothing (the PCF
	// retries deliveries — the SMF must not stack flows).
	if w := r.postNotify(t, videoRuleDecision); w.Code != http.StatusNoContent {
		t.Fatalf("repeat notify status = %d", w.Code)
	}
	if len(r.n4c.flowCreates) != 1 || len(r.n4c.flowReleases) != 0 {
		t.Fatalf("repeated identical decision must be a flow no-op (creates=%d releases=%d)",
			len(r.n4c.flowCreates), len(r.n4c.flowReleases))
	}
}

// tlveValue scans the optional-IE part of a 5GSM MODIFICATION
// COMMAND for a TLV-E IE (2-octet length) and returns its value. It
// understands exactly the IEs this SMF emits: Session-AMBR (IEI 0x2A,
// TLV) and the two TLV-E QoS IEs (0x7A rules, 0x79 descriptions).
func tlveValue(t *testing.T, body []byte, iei byte) []byte {
	t.Helper()
	i := 0
	for i < len(body) {
		cur := body[i]
		switch cur {
		case 0x2A: // Session-AMBR — TLV, 1-octet length
			if i+1 >= len(body) {
				t.Fatalf("truncated Session-AMBR IE at %d", i)
			}
			i += 2 + int(body[i+1])
		case 122, 121: // TLV-E, 2-octet length
			if i+2 >= len(body) {
				t.Fatalf("truncated TLV-E IE at %d", i)
			}
			l := int(body[i+1])<<8 | int(body[i+2])
			if cur == iei {
				return body[i+3 : i+3+l]
			}
			i += 3 + l
		default:
			t.Fatalf("unexpected IEI %#x at offset %d in %x", cur, i, body)
		}
	}
	t.Fatalf("IEI %#x not found in %x", iei, body)
	return nil
}

func ieVal(v *nas.AuthorizedQoSRules) []byte {
	if v == nil {
		return nil
	}
	return v.Value
}

func fdVal(v *nas.AuthorizedQoSFlowDescriptions) []byte {
	if v == nil {
		return nil
	}
	return v.Value
}

// --- rule removal (NULL map entry) → teardown --------------------------------

func TestSmPolicyUpdateNotify_RemovesFlowOnNullEntry(t *testing.T) {
	r := newRig(t)
	r.seed(t, func(c *SMContext) {
		c.QERID = n4.SessionQERID
		c.Flows = []QoSFlow{{
			PCCRuleID: "af-1-1-1", QFI: 2, FiveQI: 2, Precedence: 101,
			FlowDescs: []string{testDLDesc, testULDesc},
			MbrUL:     "20 Mbps", MbrDL: "20 Mbps", GbrUL: "20 Mbps", GbrDL: "20 Mbps",
			ULPDRID: 104, DLPDRID: 105, QERID: 2,
		}}
	})

	// TS 29.512 §4.2.6.2.2: NULL map entry removes the rule.
	body := `{"smPolicyDecision":{"pccRules":{"af-1-1-1":null},"qosDecs":{"qd-af-1-1-1":null}}}`
	if w := r.postNotify(t, body); w.Code != http.StatusNoContent {
		t.Fatalf("status = %d, want 204 (body: %s)", w.Code, w.Body.String())
	}

	if len(r.n4c.flowReleases) != 1 || len(r.n4c.flowReleases[0]) != 1 {
		t.Fatalf("N4 flow releases = %v, want one batch with one flow", r.n4c.flowReleases)
	}
	rel := r.n4c.flowReleases[0][0]
	if rel.ULPDRID != 104 || rel.DLPDRID != 105 || rel.QERID != 2 {
		t.Fatalf("released N4 IDs = (%d,%d,%d), want (104,105,2)", rel.ULPDRID, rel.DLPDRID, rel.QERID)
	}
	if len(r.n4c.flowCreates) != 0 {
		t.Fatalf("removal must not create flows")
	}

	// NAS: delete existing QoS rule + delete flow description. The IEs
	// are located by raw TLV-E scan: the generated decoder rejects a
	// QoS flow descriptions VALUE under 6 bytes (it applies the IE's
	// total minimum length to the value), while a single "delete
	// existing QoS flow description" entry is a spec-valid 3-byte
	// value (TS 24.501 §9.11.4.12: QFI octet + operation octet + E=0/
	// zero-parameters octet).
	n1 := r.amf.n1s[0]
	if got := tlveValue(t, n1[4:], 122); !bytes.Equal(got, []byte{2, 0, 1, 0b010 << 5}) {
		t.Fatalf("delete QoS rule IE = %x", got)
	}
	if got := tlveValue(t, n1[4:], 121); !bytes.Equal(got, []byte{2, 0b010 << 5, 0}) {
		t.Fatalf("delete flow description IE = %x", got)
	}

	if got := r.loadCtx(t).Flows; len(got) != 0 {
		t.Fatalf("flows after removal = %v, want none", got)
	}
}

// --- legacy path byte-identity ------------------------------------------------

// TestSmPolicyUpdateNotify_NoRules_LegacyBytesUnchanged pins the
// no-dedicated-flows contract: a decision without pccRules produces
// the EXACT AMBR-only MODIFICATION COMMAND (independently re-encoded
// here from the raw NAS struct), and no N4 flow operations.
func TestSmPolicyUpdateNotify_NoRules_LegacyBytesUnchanged(t *testing.T) {
	r := newRig(t)
	r.seed(t, func(c *SMContext) { c.QERID = n4.SessionQERID })

	body := `{"smPolicyDecision":{"sessRules":{"rule-1":{"sessRuleId":"rule-1","authSessAmbr":{"uplink":"50 Mbps","downlink":"80 Mbps"}}}}}`
	if w := r.postNotify(t, body); w.Code != http.StatusNoContent {
		t.Fatalf("status = %d, want 204", w.Code)
	}
	if len(r.n4c.flowCreates) != 0 || len(r.n4c.flowReleases) != 0 {
		t.Fatalf("no-rules decision must not touch dedicated flows")
	}

	// Reference bytes built directly from the NAS codec — the exact
	// pre-dynamic-QoS message shape.
	ulUnit, ulVal, _ := nasAMBR("50 Mbps")
	dlUnit, dlVal, _ := nasAMBR("80 Mbps")
	want, err := (&nas.PDUSessionModificationCommand{
		PDUSessionID: testPSI,
		PTI:          0,
		SessionAMBR: &nas.SessionAMBR{
			UnitUL: ulUnit, SessionAMBRUL: ulVal,
			UnitDL: dlUnit, SessionAMBRDL: dlVal,
		},
	}).Encode()
	if err != nil {
		t.Fatalf("reference encode: %v", err)
	}
	if len(r.amf.n1s) != 1 || !bytes.Equal(r.amf.n1s[0], want) {
		t.Fatalf("no-rules MODIFICATION COMMAND changed:\n got %x\nwant %x", r.amf.n1s[0], want)
	}
}

// TestEstablishmentAccept_NoFlows_LegacyBytesUnchanged pins the other
// legacy surface: the ESTABLISHMENT ACCEPT without dedicated flows is
// byte-identical to the single-default-rule message.
func TestEstablishmentAccept_NoFlows_LegacyBytesUnchanged(t *testing.T) {
	ueIP := netip.MustParseAddr("10.45.0.1")
	sd := "010203"
	snssai := &common.Snssai{Sst: 1, Sd: &sd}
	got, err := buildEstablishmentAccept(5, 1, ueIP, "200 Mbps", "1 Gbps", "internet",
		snssai, nil, nil, nil, 1)
	if err != nil {
		t.Fatalf("buildEstablishmentAccept: %v", err)
	}

	ulUnit, ulVal, _ := nasAMBR("200 Mbps")
	dlUnit, dlVal, _ := nasAMBR("1 Gbps")
	dnnIE := nas.DNN{Value: "internet"}
	want, err := (&nas.PDUSessionEstablishmentAccept{
		PDUSessionID:           5,
		PTI:                    1,
		SelectedPDUSessionType: nas.PDUSessionType{Value: 1},
		SelectedSSCMode:        nas.SSCMode{Value: 1},
		AuthorizedQoSRules:     nas.AuthorizedQoSRules{Value: defaultQoSRule(1)},
		SessionAMBR: nas.SessionAMBR{
			UnitUL: ulUnit, SessionAMBRUL: ulVal,
			UnitDL: dlUnit, SessionAMBRDL: dlVal,
		},
		PDUAddress: &nas.PDUAddress{Value: []byte{0x01, 10, 45, 0, 1}},
		SNSSAI:     &nas.SNSSAI{Value: []byte{0x01, 0x01, 0x02, 0x03}},
		DNN:        &dnnIE,
	}).Encode()
	if err != nil {
		t.Fatalf("reference encode: %v", err)
	}
	if !bytes.Equal(got, want) {
		t.Fatalf("no-flows ESTABLISHMENT ACCEPT changed:\n got %x\nwant %x", got, want)
	}
}

// --- recovery restores dedicated flows ----------------------------------------

func TestRestoreN4Sessions_RecreatesDedicatedFlows(t *testing.T) {
	r := newRig(t)
	ctx := context.Background()
	r.seed(t, func(c *SMContext) {
		c.QERID = n4.SessionQERID
		c.Flows = []QoSFlow{{
			PCCRuleID: "af-1-1-1", QFI: 2, FiveQI: 2, Precedence: 101,
			FlowDescs: []string{testDLDesc, testULDesc},
			MbrUL:     "20 Mbps", MbrDL: "20 Mbps", GbrUL: "20 Mbps", GbrDL: "20 Mbps",
			ULPDRID: 104, DLPDRID: 105, QERID: 2,
		}}
	})
	r.h.indexAdd(ctx, testRef)

	if err := r.h.RestoreN4Sessions(ctx); err != nil {
		t.Fatalf("RestoreN4Sessions: %v", err)
	}
	if len(r.n4c.establishes) != 1 {
		t.Fatalf("re-establishments = %d, want 1", len(r.n4c.establishes))
	}
	p := r.n4c.establishes[0]
	if len(p.Flows) != 1 {
		t.Fatalf("re-establishment flows = %d, want the persisted dedicated flow", len(p.Flows))
	}
	f := p.Flows[0]
	if f.QFI != 2 || f.ULPDRID != 104 || f.DLPDRID != 105 || f.QERID != 2 {
		t.Fatalf("restored flow IDs = (qfi=%d,%d,%d,%d), want (2,104,105,2)",
			f.QFI, f.ULPDRID, f.DLPDRID, f.QERID)
	}
	if f.GBRULKbps != 20_000 || f.MBRDLKbps != 20_000 {
		t.Fatalf("restored flow rates = GBR %d / MBR %d, want 20000/20000", f.GBRULKbps, f.MBRDLKbps)
	}
	if len(f.ULFlowDescs) != 1 || len(f.DLFlowDescs) != 1 {
		t.Fatalf("restored flow SDFs = %v/%v", f.ULFlowDescs, f.DLFlowDescs)
	}
}

// --- QFI allocation -----------------------------------------------------------

func TestAllocateQFI(t *testing.T) {
	q, err := allocateQFI(nil)
	if err != nil || q != 2 {
		t.Fatalf("first QFI = %d (%v), want 2", q, err)
	}
	q, err = allocateQFI([]QoSFlow{{QFI: 2}, {QFI: 3}, {QFI: 5}})
	if err != nil || q != 4 {
		t.Fatalf("QFI with 2,3,5 used = %d (%v), want 4", q, err)
	}
	var full []QoSFlow
	for i := 2; i <= 63; i++ {
		full = append(full, QoSFlow{QFI: uint8(i)})
	}
	if _, err := allocateQFI(full); err == nil {
		t.Fatalf("exhausted QFI space must error")
	}
}

// --- one-sided flow descriptions get the swapped counterpart -------------------

func TestDirectionalDescs_SwapsMissingDirection(t *testing.T) {
	ul, dl := directionalDescs([]string{testDLDesc}) // DL only
	if len(dl) != 1 || dl[0] != testDLDesc {
		t.Fatalf("dl = %v", dl)
	}
	// Mirror of "permit out 17 from 192.168.10.5 to any 5004": the UL
	// packet has src = UE side (port 5004), dst = the remote host.
	if len(ul) != 1 || ul[0] != "permit in 17 from any 5004 to 192.168.10.5" {
		t.Fatalf("swapped ul = %v, want the mirrored description", ul)
	}
}
