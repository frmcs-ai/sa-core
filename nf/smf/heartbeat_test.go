// Copyright (c) 2026 MakeMyTechnology. All rights reserved.

package smf

import (
	"context"
	"encoding/json"
	"errors"
	"testing"

	"github.com/makemytechnology/mmt-studio-core/infra/timers"
	"github.com/makemytechnology/mmt-studio-core/platform/fsm"
	"github.com/makemytechnology/mmt-studio-core/platform/state"
)

type fakeAssoc struct {
	up           bool
	checkErr     error
	reassocErr   error
	checks       int
	reassociates int
	markedDown   int
	// peerRTS is what PeerRecoveryTimeStamp reports — the fake UPF's
	// §8.2.65 Recovery Time Stamp as observed on the last response.
	peerRTS uint32
}

func (f *fakeAssoc) Check(context.Context) error {
	f.checks++
	return f.checkErr
}
func (f *fakeAssoc) AssociationUp() bool { return f.up }
func (f *fakeAssoc) MarkAssociationDown() {
	f.markedDown++
	f.up = false
}
func (f *fakeAssoc) Reassociate(context.Context) error {
	f.reassociates++
	if f.reassocErr == nil {
		f.up = true
	}
	return f.reassocErr
}
func (f *fakeAssoc) PeerRecoveryTimeStamp() uint32 { return f.peerRTS }

type fakeArmer struct {
	arms []struct {
		entityKey string
		op        fsm.TimerOp
	}
}

func (f *fakeArmer) Arm(_ context.Context, entityKey string, op fsm.TimerOp) error {
	f.arms = append(f.arms, struct {
		entityKey string
		op        fsm.TimerOp
	}{entityKey, op})
	return nil
}

// TestHeartbeat_StartArmsPersistentTimer — the association supervision
// timer is armed on the persistent scheduler (TS 29.244 §6.2.2), keyed
// by the UPF peer, at timers.TPFCPHeartbeat.
func TestHeartbeat_StartArmsPersistentTimer(t *testing.T) {
	armer := &fakeArmer{}
	s := newPFCPSupervisor(armer, &fakeAssoc{up: true}, "upf.test:8805", nil)
	if err := s.Start(context.Background()); err != nil {
		t.Fatalf("Start: %v", err)
	}
	if len(armer.arms) != 1 {
		t.Fatalf("arms = %d, want 1", len(armer.arms))
	}
	a := armer.arms[0]
	if a.entityKey != "upf.test:8805" || a.op.ID != timerPFCPHeartbeat {
		t.Fatalf("armed %q/%q, want upf.test:8805/%s", a.entityKey, a.op.ID, timerPFCPHeartbeat)
	}
	if a.op.After != timers.TPFCPHeartbeat {
		t.Fatalf("interval = %v, want %v", a.op.After, timers.TPFCPHeartbeat)
	}
	if a.op.OnFire.Type != eventPFCPHeartbeatDue {
		t.Fatalf("OnFire.Type = %d, want %d", a.op.OnFire.Type, eventPFCPHeartbeatDue)
	}
}

// TestHeartbeat_SuccessRearms — a healthy heartbeat re-arms the timer
// and leaves the association up.
func TestHeartbeat_SuccessRearms(t *testing.T) {
	armer := &fakeArmer{}
	assoc := &fakeAssoc{up: true}
	s := newPFCPSupervisor(armer, assoc, "upf", nil)

	s.onFire(context.Background())
	if assoc.checks != 1 || assoc.markedDown != 0 || assoc.reassociates != 0 {
		t.Fatalf("checks/markedDown/reassociates = %d/%d/%d, want 1/0/0",
			assoc.checks, assoc.markedDown, assoc.reassociates)
	}
	if len(armer.arms) != 1 {
		t.Fatalf("re-arms = %d, want 1", len(armer.arms))
	}
}

// TestHeartbeat_FailureMarksDownAndRearms — an exhausted heartbeat
// (the n4 client already retried NPFCPRetries × TPFCPRetransmit per
// TS 29.244 §6.4) declares the association down; supervision keeps
// running so the peer can be re-associated later.
func TestHeartbeat_FailureMarksDownAndRearms(t *testing.T) {
	armer := &fakeArmer{}
	assoc := &fakeAssoc{up: true, checkErr: errors.New("no response after 4 attempts")}
	s := newPFCPSupervisor(armer, assoc, "upf", nil)

	s.onFire(context.Background())
	if assoc.markedDown != 1 {
		t.Fatalf("markedDown = %d, want 1", assoc.markedDown)
	}
	if len(armer.arms) != 1 {
		t.Fatal("timer must be re-armed even after the association goes down")
	}

	// Next fire: association is down — attempt re-association
	// (TS 29.244 §6.2.6.2) instead of heartbeating.
	s.onFire(context.Background())
	if assoc.reassociates != 1 || !assoc.up {
		t.Fatalf("reassociates = %d, up = %v, want 1/true", assoc.reassociates, assoc.up)
	}
	if len(armer.arms) != 2 {
		t.Fatalf("re-arms = %d, want 2", len(armer.arms))
	}

	// And once re-associated, the following fire heartbeats again.
	assoc.checkErr = nil
	s.onFire(context.Background())
	if assoc.checks != 2 {
		t.Fatalf("checks = %d, want 2", assoc.checks)
	}
}

// --- UPF-restart recovery via Recovery Time Stamp (TS 29.244 §8.2.65) --------

type fakeAssocStore struct {
	recs map[string]state.Record
	puts int
}

func newFakeAssocStore() *fakeAssocStore {
	return &fakeAssocStore{recs: map[string]state.Record{}}
}

func (f *fakeAssocStore) PutRecord(_ context.Context, _, _, id string, r state.Record) error {
	f.puts++
	f.recs[id] = r
	return nil
}

func (f *fakeAssocStore) GetRecord(_ context.Context, _, _, id string) (state.Record, error) {
	r, ok := f.recs[id]
	if !ok {
		return state.Record{}, state.ErrNotFound
	}
	return r, nil
}

func (f *fakeAssocStore) storedRTS(t *testing.T, peer string) uint32 {
	t.Helper()
	rec, ok := f.recs[peer]
	if !ok {
		return 0
	}
	var ar assocRecord
	if err := json.Unmarshal(rec.Body, &ar); err != nil {
		t.Fatalf("decode assoc record: %v", err)
	}
	return ar.RecoveryTimeStamp
}

type fakeRestorer struct {
	calls int
	err   error
}

func (f *fakeRestorer) RestoreN4Sessions(context.Context) error {
	f.calls++
	return f.err
}

// TestHeartbeat_FirstObservationPersistsRecoveryTS — the first
// Recovery Time Stamp seen for a peer is recorded as the baseline;
// no restart is inferred and no restoration runs.
func TestHeartbeat_FirstObservationPersistsRecoveryTS(t *testing.T) {
	st := newFakeAssocStore()
	rst := &fakeRestorer{}
	assoc := &fakeAssoc{up: true, peerRTS: 1000}
	s := newPFCPSupervisor(&fakeArmer{}, assoc, "upf", nil).WithRecovery(st, rst)

	s.onFire(context.Background())
	if got := st.storedRTS(t, "upf"); got != 1000 {
		t.Fatalf("stored RTS = %d, want 1000", got)
	}
	if rst.calls != 0 || assoc.reassociates != 0 {
		t.Fatalf("restore/reassociate ran on first observation: %d/%d",
			rst.calls, assoc.reassociates)
	}
}

// TestHeartbeat_UnchangedRecoveryTSIsQuiet — the steady state: the
// same Recovery Time Stamp on every heartbeat triggers nothing and
// is not re-persisted.
func TestHeartbeat_UnchangedRecoveryTSIsQuiet(t *testing.T) {
	st := newFakeAssocStore()
	rst := &fakeRestorer{}
	assoc := &fakeAssoc{up: true, peerRTS: 1000}
	s := newPFCPSupervisor(&fakeArmer{}, assoc, "upf", nil).WithRecovery(st, rst)

	s.onFire(context.Background()) // first observation
	puts := st.puts
	s.onFire(context.Background()) // steady state
	s.onFire(context.Background())
	if st.puts != puts || rst.calls != 0 || assoc.reassociates != 0 {
		t.Fatalf("steady state acted: puts=%d restores=%d reassociates=%d",
			st.puts-puts, rst.calls, assoc.reassociates)
	}
}

// TestHeartbeat_NewerRecoveryTSTriggersRecovery — scenario 17: a
// heartbeat answered with a NEWER Recovery Time Stamp (§8.2.65) means
// the UPF restarted and lost its sessions. The supervisor re-runs
// Association Setup (§6.2.6.2), re-creates the sessions from UDSF,
// and only then persists the new baseline.
func TestHeartbeat_NewerRecoveryTSTriggersRecovery(t *testing.T) {
	st := newFakeAssocStore()
	rst := &fakeRestorer{}
	assoc := &fakeAssoc{up: true, peerRTS: 1000}
	s := newPFCPSupervisor(&fakeArmer{}, assoc, "upf", nil).WithRecovery(st, rst)

	s.onFire(context.Background()) // baseline 1000

	assoc.peerRTS = 2000 // UPF restarted
	s.onFire(context.Background())
	if assoc.reassociates != 1 {
		t.Fatalf("reassociates = %d, want 1 (fresh association on the restarted UPF)", assoc.reassociates)
	}
	if rst.calls != 1 {
		t.Fatalf("restores = %d, want 1", rst.calls)
	}
	if got := st.storedRTS(t, "upf"); got != 2000 {
		t.Fatalf("stored RTS = %d, want the new baseline 2000", got)
	}
}

// TestHeartbeat_RestoreFailureRetriesNextFire — a partial restoration
// leaves the old baseline in place so the NEXT heartbeat fire detects
// the same restart again and retries the sweep.
func TestHeartbeat_RestoreFailureRetriesNextFire(t *testing.T) {
	st := newFakeAssocStore()
	rst := &fakeRestorer{err: errors.New("one session failed")}
	assoc := &fakeAssoc{up: true, peerRTS: 1000}
	s := newPFCPSupervisor(&fakeArmer{}, assoc, "upf", nil).WithRecovery(st, rst)

	s.onFire(context.Background()) // baseline 1000

	assoc.peerRTS = 2000
	s.onFire(context.Background())
	if got := st.storedRTS(t, "upf"); got != 1000 {
		t.Fatalf("stored RTS = %d, want the OLD baseline 1000 after a failed restore", got)
	}

	// Restoration recovers — the next fire retries and completes.
	rst.err = nil
	s.onFire(context.Background())
	if rst.calls != 2 {
		t.Fatalf("restores = %d, want 2 (retry on next fire)", rst.calls)
	}
	if got := st.storedRTS(t, "upf"); got != 2000 {
		t.Fatalf("stored RTS = %d, want 2000 after the successful retry", got)
	}
}

// TestHeartbeat_ReassociateAfterOutageChecksRestart — a UPF that was
// unreachable (association down) and comes back with a new Recovery
// Time Stamp is recognized as restarted right at re-association: the
// Association Setup Response carries the stamp (§7.4.4.2).
func TestHeartbeat_ReassociateAfterOutageChecksRestart(t *testing.T) {
	st := newFakeAssocStore()
	rst := &fakeRestorer{}
	assoc := &fakeAssoc{up: true, peerRTS: 1000}
	s := newPFCPSupervisor(&fakeArmer{}, assoc, "upf", nil).WithRecovery(st, rst)

	s.onFire(context.Background()) // baseline 1000

	// Outage: heartbeat exhausts §6.4 retries — association down.
	assoc.checkErr = errors.New("no response after 4 attempts")
	s.onFire(context.Background())
	if assoc.up {
		t.Fatal("association should be down after exhausted heartbeat")
	}

	// UPF back, restarted (new RTS observed on the setup response).
	assoc.checkErr = nil
	assoc.peerRTS = 2000
	s.onFire(context.Background()) // reassociate path
	if rst.calls != 1 {
		t.Fatalf("restores = %d, want 1 (restart detected at re-association)", rst.calls)
	}
	if got := st.storedRTS(t, "upf"); got != 2000 {
		t.Fatalf("stored RTS = %d, want 2000", got)
	}
}
