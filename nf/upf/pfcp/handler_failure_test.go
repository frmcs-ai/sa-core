package pfcp

import (
	"errors"
	"net"
	"testing"

	gen "github.com/makemytechnology/mmt-studio-core/codecs/gen/pfcp"
)

type failingManager struct {
	*recorderHook
	op      string
	commits int
}

func (h *failingManager) DeleteSession(imsi string, psi uint8) error {
	if h.op == "delete" {
		return errors.New("backend deletion failed")
	}
	return h.recorderHook.DeleteSession(imsi, psi)
}

func (h *failingManager) CreateSession(imsi string, psi uint8, dnn string, sst uint8, sd, ip uint32, pdn uint8) error {
	if h.op == "create" {
		return errors.New("session capacity exhausted")
	}
	return h.recorderHook.CreateSession(imsi, psi, dnn, sst, sd, ip, pdn)
}
func (h *failingManager) AddFAR(imsi string, psi uint8, id uint32, action, dst uint8, teid, peer uint32, port uint16, ohc uint8) error {
	if h.op == "far" {
		return errors.New("rule capacity exhausted")
	}
	return h.recorderHook.AddFAR(imsi, psi, id, action, dst, teid, peer, port, ohc)
}
func (h *failingManager) CommitSession(string, uint8) error {
	h.commits++
	if h.op == "commit" {
		return errors.New("dataplane commit failed")
	}
	return nil
}

func failureEstablishment() *gen.SessionEstablishmentRequest {
	return &gen.SessionEstablishmentRequest{
		NodeID:    gen.NodeID{Type: 0, IPv4: net.IPv4(10, 0, 0, 1).To4()},
		CPFSEID:   gen.FSEID{SEID: 123, IPv4: net.IPv4(10, 0, 0, 1).To4()},
		UserID:    &gen.UserID{SUPI: "001010000000001", NAI: "1"},
		CreatePDR: []gen.CreatePDR{{PDRID: gen.PacketDetectionRuleID{Value: 1}, Precedence: gen.Precedence{Value: 10}, PDI: gen.PDI{SourceInterface: gen.SourceInterface{Value: 0}}, FARID: &gen.FARID{Value: 1}}},
		CreateFAR: []gen.CreateFAR{{FARID: gen.FARID{Value: 1}, ApplyAction: gen.ApplyAction{DROP: 1}}},
	}
}

func TestEstablishmentRejectsEveryBackendFailure(t *testing.T) {
	for _, op := range []string{"create", "far", "commit"} {
		t.Run(op, func(t *testing.T) {
			r := newRig(t)
			f := &failingManager{recorderHook: r.hook, op: op}
			r.upf.requestMu.Lock()
			r.h.mgr = f
			r.upf.requestMu.Unlock()
			raw, err := r.cp.SendRequest(r.upfAt, EncodedMessage{MsgType: gen.MessageTypeSessionEstablishmentRequest, IEs: mustIEs(t, failureEstablishment())})
			if err != nil {
				t.Fatal(err)
			}
			// Receiving a UDP response is not a Go memory synchronization event.
			// Wait for the handler to finish before inspecting its fault recorder.
			r.upf.requestMu.Lock()
			defer r.upf.requestMu.Unlock()
			var response gen.SessionEstablishmentResponse
			if err := response.Decode(raw); err != nil {
				t.Fatal(err)
			}
			if response.Cause.Value == CauseRequestAccepted {
				t.Fatal("failed backend was accepted")
			}
			r.h.mu.Lock()
			count := len(r.h.sessions) + len(r.h.byIMSI)
			r.h.mu.Unlock()
			if count != 0 {
				t.Fatalf("failed establishment published %d context entries", count)
			}
			if f.deletedSessions != 1 {
				t.Fatalf("rollback deletes=%d", f.deletedSessions)
			}
			if op != "commit" && f.commits != 0 {
				t.Fatal("commit ran after earlier error")
			}
		})
	}
}

func TestAdvertisedPFCPAddressesAreConfigured(t *testing.T) {
	r := newRig(t)
	n4, n3 := net.IPv4(10, 1, 2, 3).To4(), net.IPv4(10, 4, 5, 6).To4()
	h, err := NewHandlerWithIPv4(r.upf, r.hook, n4, n3)
	if err != nil {
		t.Fatal(err)
	}
	r.h = h
	h.mu.Lock()
	h.cpRecoveryTS[r.cp.LocalAddr().IP.String()] = 123
	h.mu.Unlock()
	response := r.establish(t, "001010000000002", 124, nil)
	if !response.NodeID.IPv4.Equal(n4) || response.UPFSEID == nil || !response.UPFSEID.IPv4.Equal(n4) {
		t.Fatalf("wrong N4 endpoints: %+v", response)
	}
	if len(response.CreatedPDR) != 1 || !response.CreatedPDR[0].FTEID.IPv4.Equal(n3) {
		t.Fatal("wrong N3 F-TEID address")
	}
	if _, err := NewHandlerWithIPv4(r.upf, r.hook, net.IPv4zero, n3); err == nil {
		t.Fatal("wildcard advertised address accepted")
	}
}

func TestEstablishmentRequiresAssociation(t *testing.T) {
	r := newRig(t)
	r.h.mu.Lock()
	clear(r.h.cpRecoveryTS)
	r.h.mu.Unlock()
	raw, err := r.cp.SendRequest(r.upfAt, EncodedMessage{MsgType: gen.MessageTypeSessionEstablishmentRequest, IEs: mustIEs(t, failureEstablishment())})
	if err != nil {
		t.Fatal(err)
	}
	r.upf.requestMu.Lock()
	defer r.upf.requestMu.Unlock()
	var response gen.SessionEstablishmentResponse
	if err := response.Decode(raw); err != nil {
		t.Fatal(err)
	}
	if response.Cause.Value != CauseNoEstablishedAssociation {
		t.Fatalf("cause=%d", response.Cause.Value)
	}
	if r.hook.createSessions != 0 {
		t.Fatal("unassociated peer reached dataplane")
	}
}

func TestMissingMandatoryIEReportsCauseAndOffendingIE(t *testing.T) {
	r := newRig(t)
	raw, err := r.cp.SendRequest(r.upfAt, EncodedMessage{MsgType: gen.MessageTypeSessionEstablishmentRequest})
	if err != nil {
		t.Fatal(err)
	}
	r.upf.requestMu.Lock()
	defer r.upf.requestMu.Unlock()
	var response gen.SessionEstablishmentResponse
	if err := response.Decode(raw); err != nil {
		t.Fatal(err)
	}
	if response.Cause.Value != CauseMandatoryIEMissing || response.OffendingIE == nil || response.OffendingIE.Value != 60 {
		t.Fatalf("cause=%d offending=%+v", response.Cause.Value, response.OffendingIE)
	}
	if r.hook.createSessions != 0 {
		t.Fatal("invalid request reached dataplane")
	}
}

type rollbackManager struct {
	*recorderHook
	action           uint8
	calls, rollbacks int
}

func (m *rollbackManager) ApplySessionModification(_ string, _ uint8, apply func() error) error {
	before := m.action
	if err := apply(); err != nil {
		m.action = before
		m.rollbacks++
		return err
	}
	return nil
}
func (m *rollbackManager) DeactivateDLFAR(_ string, _ uint8, id uint32) error {
	m.calls++
	if id != 1 {
		return errors.New("rule does not exist")
	}
	m.action = 2
	return nil
}

type withoutTransaction struct{ ManagerHook }

func TestModificationRollsBackEarlierRuleAndDoesNotPublishMetadata(t *testing.T) {
	for _, transactional := range []bool{true, false} {
		t.Run(map[bool]string{true: "rollback", false: "unsupported-backend"}[transactional], func(t *testing.T) {
			r := newRig(t)
			est := r.establish(t, "001010000000071", 771, nil)
			r.upf.requestMu.Lock()
			before := r.h.sessions[est.UPFSEID.SEID]
			manager := &rollbackManager{recorderHook: r.hook, action: 1}
			if transactional {
				r.h.mgr = manager
			} else {
				r.h.mgr = &withoutTransaction{manager}
			}
			r.upf.requestMu.Unlock()
			req := &gen.SessionModificationRequest{UpdateFAR: []gen.UpdateFAR{
				{FARID: gen.FARID{Value: 1}, ApplyAction: &gen.ApplyAction{BUFF: 1}},
				{FARID: gen.FARID{Value: 99}, ApplyAction: &gen.ApplyAction{BUFF: 1}},
			}}
			raw, err := r.cp.SendRequest(r.upfAt, EncodedMessage{MsgType: gen.MessageTypeSessionModificationRequest, SEID: est.UPFSEID.SEID, IEs: mustIEs(t, req)})
			if err != nil {
				t.Fatal(err)
			}
			r.upf.requestMu.Lock()
			defer r.upf.requestMu.Unlock()
			var response gen.SessionModificationResponse
			if err := response.Decode(raw); err != nil {
				t.Fatal(err)
			}
			if response.Cause.Value == CauseRequestAccepted || manager.action != 1 {
				t.Fatal("partial modification accepted or retained")
			}
			if r.h.sessions[est.UPFSEID.SEID] != before {
				t.Fatal("failed modification published cloned metadata")
			}
			if transactional && (manager.calls != 2 || manager.rollbacks != 1) {
				t.Fatalf("calls=%d rollbacks=%d", manager.calls, manager.rollbacks)
			}
			if !transactional && manager.calls != 0 {
				t.Fatal("unsupported transaction backend mutated")
			}
		})
	}
}

func TestMalformedDeletionNeverDeletesSession(t *testing.T) {
	r := newRig(t)
	est := r.establish(t, "001010000000072", 772, nil)
	raw, err := r.cp.SendRequest(r.upfAt, EncodedMessage{MsgType: gen.MessageTypeSessionDeletionRequest, SEID: est.UPFSEID.SEID, IEs: []byte{0, 1, 0, 4, 0}})
	if err != nil {
		t.Fatal(err)
	}
	r.upf.requestMu.Lock()
	defer r.upf.requestMu.Unlock()
	var response gen.SessionDeletionResponse
	if err := response.Decode(raw); err != nil {
		t.Fatal(err)
	}
	if response.Cause.Value == CauseRequestAccepted || r.hook.deletedSessions != 0 || r.h.sessions[est.UPFSEID.SEID] == nil {
		t.Fatal("malformed deletion changed session")
	}
}

func TestDeletionFailureIsNotAcceptedAndRetainsRecoveryContext(t *testing.T) {
	r := newRig(t)
	est := r.establish(t, "001010000000073", 773, nil)
	r.upf.requestMu.Lock()
	r.h.mgr = &failingManager{recorderHook: r.hook, op: "delete"}
	r.upf.requestMu.Unlock()
	raw, err := r.cp.SendRequest(r.upfAt, EncodedMessage{MsgType: gen.MessageTypeSessionDeletionRequest, SEID: est.UPFSEID.SEID})
	if err != nil {
		t.Fatal(err)
	}
	r.upf.requestMu.Lock()
	defer r.upf.requestMu.Unlock()
	var response gen.SessionDeletionResponse
	if err := response.Decode(raw); err != nil {
		t.Fatal(err)
	}
	if response.Cause.Value == CauseRequestAccepted || r.h.sessions[est.UPFSEID.SEID] == nil {
		t.Fatal("failed deletion accepted or recovery context lost")
	}
}
