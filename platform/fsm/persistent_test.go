// Copyright (c) 2026 MakeMyTechnology. All rights reserved.

package fsm_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"

	"github.com/makemytechnology/mmt-studio-core/platform/sbihttp"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	gen "github.com/makemytechnology/mmt-studio-core/codecs/gen/sbi/nudsf_datarepository"
	"github.com/makemytechnology/mmt-studio-core/platform/fsm"
	"github.com/makemytechnology/mmt-studio-core/platform/state"
)

// --- toy domain state + codec ---

// ueState is a tiny stand-in for an AMF UE context. Encoded as JSON.
type ueState struct {
	Name string `json:"name"`
	Step int    `json:"step"`
}

func (s *ueState) String() string { return fmt.Sprintf("%s@%d", s.Name, s.Step) }

type ueCodec struct{}

func (ueCodec) Marshal(s fsm.State) ([]byte, error) {
	v, ok := s.(*ueState)
	if !ok {
		return nil, fmt.Errorf("ueCodec: not a *ueState: %T", s)
	}
	return json.Marshal(v)
}

func (ueCodec) Unmarshal(b []byte) (fsm.State, error) {
	v := &ueState{}
	if err := json.Unmarshal(b, v); err != nil {
		return nil, err
	}
	return v, nil
}

const (
	evAdvance = iota + 1
	evNoop
	evDelete
	evArmTimer
	evEmit
	evReadName
)

// --- stateful fake UDSF (per-test, in-memory) ---

// memUDSF answers the Nudsf-DR CRUD surface from an in-memory map.
// Realm/Storage/RecordID is the composite key. Used for fsm-package
// tests so we exercise the real platform/state client + the
// dispatcher logic against an HTTP loopback, without needing
// Testcontainers in the FSM package.
type memUDSF struct {
	srv *httptest.Server

	mu      sync.Mutex
	records map[string]gen.RecordBody // path → body

	// Atomic counters for verifying call counts in tests.
	puts    atomic.Int64
	gets    atomic.Int64
	deletes atomic.Int64
}

func newMemUDSF(t *testing.T) *memUDSF {
	t.Helper()
	m := &memUDSF{records: make(map[string]gen.RecordBody)}
	mux := http.NewServeMux()
	mux.HandleFunc("/", m.serve)
	m.srv = httptest.NewServer(sbihttp.H2C(mux))
	t.Cleanup(m.srv.Close)
	return m
}

func (m *memUDSF) serve(w http.ResponseWriter, r *http.Request) {
	// Strip the /nudsf-dr/v1 prefix.
	const prefix = "/nudsf-dr/v1"
	if !strings.HasPrefix(r.URL.Path, prefix) {
		http.NotFound(w, r)
		return
	}
	tail := strings.TrimPrefix(r.URL.Path, prefix)
	// HEAD / readiness probe.
	if r.Method == http.MethodHead && (tail == "" || tail == "/") {
		w.WriteHeader(http.StatusNoContent)
		return
	}
	key := tail
	switch r.Method {
	case http.MethodPut:
		m.puts.Add(1)
		body, err := io.ReadAll(r.Body)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		var rb gen.RecordBody
		if err := json.Unmarshal(body, &rb); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		m.mu.Lock()
		_, existed := m.records[key]
		m.records[key] = rb
		m.mu.Unlock()
		if existed {
			w.WriteHeader(http.StatusNoContent)
		} else {
			w.WriteHeader(http.StatusCreated)
		}
	case http.MethodGet:
		m.gets.Add(1)
		m.mu.Lock()
		rb, ok := m.records[key]
		m.mu.Unlock()
		if !ok {
			writeProblem(w, http.StatusNotFound, "RECORD_NOT_FOUND")
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_ = json.NewEncoder(w).Encode(rb)
	case http.MethodDelete:
		m.deletes.Add(1)
		m.mu.Lock()
		_, ok := m.records[key]
		delete(m.records, key)
		m.mu.Unlock()
		if ok {
			w.WriteHeader(http.StatusNoContent)
		} else {
			writeProblem(w, http.StatusNotFound, "RECORD_NOT_FOUND")
		}
	default:
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
	}
}

func writeProblem(w http.ResponseWriter, status int, cause string) {
	w.Header().Set("Content-Type", "application/problem+json")
	w.WriteHeader(status)
	_, _ = fmt.Fprintf(w, `{"cause":%q,"status":%d}`, cause, status)
}

func (m *memUDSF) has(realm, storage, recordID string) bool {
	key := fmt.Sprintf("/%s/%s/records/%s", realm, storage, recordID)
	m.mu.Lock()
	_, ok := m.records[key]
	m.mu.Unlock()
	return ok
}

// --- shared test helpers ---

func newStateClient(t *testing.T, endpoint string) *state.Client {
	t.Helper()
	c, err := state.New(state.Config{
		Endpoint:        endpoint,
		APIVersion:      "v1",
		RequestTimeout:  2 * time.Second,
		DialTimeout:     time.Second,
		IdleConnTimeout: 5 * time.Second,
	})
	if err != nil {
		t.Fatalf("state.New: %v", err)
	}
	if err := c.Start(context.Background()); err != nil {
		t.Fatalf("state.Start: %v", err)
	}
	t.Cleanup(func() { _ = c.Stop(context.Background()) })
	return c
}

func newDispatcher(t *testing.T, sc *state.Client, h fsm.Handler, sched fsm.Scheduler) *fsm.PersistentDispatcher {
	t.Helper()
	d, err := fsm.NewPersistentDispatcher(fsm.PersistentConfig{
		State:       sc,
		Realm:       "amf",
		Storage:     "ue-ctx",
		Codec:       ueCodec{},
		Handler:     h,
		Initial:     &ueState{Name: "", Step: 0},
		Scheduler:   sched,
		ContentType: "application/json",
	})
	if err != nil {
		t.Fatalf("NewPersistentDispatcher: %v", err)
	}
	return d
}

// --- tests ---

func TestPersistent_FirstDispatch_LoadsInitial_PersistsNext(t *testing.T) {
	udsf := newMemUDSF(t)
	sc := newStateClient(t, udsf.srv.URL)

	h := func(st fsm.State, ev fsm.Event) fsm.Action {
		u := st.(*ueState)
		switch ev.Type {
		case evAdvance:
			return fsm.Action{Next: &ueState{Name: "alice", Step: u.Step + 1}}
		}
		return fsm.Action{}
	}
	d := newDispatcher(t, sc, h, nil)

	_, err := d.Dispatch(context.Background(), "supi-001", fsm.Event{Type: evAdvance})
	if err != nil {
		t.Fatalf("Dispatch: %v", err)
	}

	if !udsf.has("amf", "ue-ctx", "supi-001") {
		t.Fatal("record was not persisted")
	}
	if got := udsf.puts.Load(); got != 1 {
		t.Fatalf("puts = %d, want 1", got)
	}

	// Second event should LOAD (GET=2) the just-written state, advance,
	// PUT again.
	_, err = d.Dispatch(context.Background(), "supi-001", fsm.Event{Type: evAdvance})
	if err != nil {
		t.Fatalf("Dispatch 2: %v", err)
	}
	if got := udsf.puts.Load(); got != 2 {
		t.Fatalf("puts = %d, want 2", got)
	}
	if got := udsf.gets.Load(); got != 2 {
		t.Fatalf("gets = %d, want 2", got)
	}
}

func TestPersistent_HandlerWithoutNext_NoWrite(t *testing.T) {
	udsf := newMemUDSF(t)
	sc := newStateClient(t, udsf.srv.URL)

	h := func(st fsm.State, ev fsm.Event) fsm.Action {
		if ev.Type == evNoop {
			return fsm.Action{} // observe only
		}
		return fsm.Action{Next: &ueState{Name: "x", Step: 1}}
	}
	d := newDispatcher(t, sc, h, nil)

	_, err := d.Dispatch(context.Background(), "supi-002", fsm.Event{Type: evNoop})
	if err != nil {
		t.Fatalf("Dispatch: %v", err)
	}
	if udsf.has("amf", "ue-ctx", "supi-002") {
		t.Fatal("noop handler should not have written a record")
	}
	if got := udsf.puts.Load(); got != 0 {
		t.Fatalf("puts = %d, want 0", got)
	}
}

func TestPersistent_IdenticalState_NoWrite(t *testing.T) {
	udsf := newMemUDSF(t)
	sc := newStateClient(t, udsf.srv.URL)

	target := &ueState{Name: "carol", Step: 5}
	h := func(st fsm.State, ev fsm.Event) fsm.Action {
		// Always return the same state — encoded bytes match → no PUT.
		return fsm.Action{Next: &ueState{Name: target.Name, Step: target.Step}}
	}
	d := newDispatcher(t, sc, h, nil)

	// First dispatch writes (Initial → target).
	_, _ = d.Dispatch(context.Background(), "supi-003", fsm.Event{Type: evAdvance})
	// Second dispatch returns same state — no write.
	_, _ = d.Dispatch(context.Background(), "supi-003", fsm.Event{Type: evAdvance})

	if got := udsf.puts.Load(); got != 1 {
		t.Fatalf("puts = %d, want 1 (second event was a same-state no-op)", got)
	}
}

func TestPersistent_Tombstone_DeletesRecord(t *testing.T) {
	udsf := newMemUDSF(t)
	sc := newStateClient(t, udsf.srv.URL)

	h := func(st fsm.State, ev fsm.Event) fsm.Action {
		switch ev.Type {
		case evAdvance:
			return fsm.Action{Next: &ueState{Name: "dora", Step: 1}}
		case evDelete:
			return fsm.Action{Next: fsm.Tombstone}
		}
		return fsm.Action{}
	}
	d := newDispatcher(t, sc, h, nil)

	_, _ = d.Dispatch(context.Background(), "supi-004", fsm.Event{Type: evAdvance})
	if !udsf.has("amf", "ue-ctx", "supi-004") {
		t.Fatal("setup: record not present")
	}
	_, err := d.Dispatch(context.Background(), "supi-004", fsm.Event{Type: evDelete})
	if err != nil {
		t.Fatalf("Dispatch delete: %v", err)
	}
	if udsf.has("amf", "ue-ctx", "supi-004") {
		t.Fatal("record still present after Tombstone")
	}
	if got := udsf.deletes.Load(); got != 1 {
		t.Fatalf("deletes = %d, want 1", got)
	}
}

func TestPersistent_ReplyDelivered(t *testing.T) {
	udsf := newMemUDSF(t)
	sc := newStateClient(t, udsf.srv.URL)

	h := func(st fsm.State, ev fsm.Event) fsm.Action {
		u := st.(*ueState)
		if ev.Type == evReadName {
			return fsm.Action{Reply: "name=" + u.Name}
		}
		return fsm.Action{Next: &ueState{Name: "eve", Step: 1}}
	}
	d := newDispatcher(t, sc, h, nil)

	// Seed the record.
	_, _ = d.Dispatch(context.Background(), "supi-005", fsm.Event{Type: evAdvance})

	// Synchronous reply via Event.Reply chan.
	replyCh := make(chan any, 1)
	got, err := d.Dispatch(context.Background(), "supi-005", fsm.Event{Type: evReadName, Reply: replyCh})
	if err != nil {
		t.Fatalf("Dispatch: %v", err)
	}
	if got != "name=eve" {
		t.Fatalf("return value = %v, want name=eve", got)
	}
	select {
	case r := <-replyCh:
		if r != "name=eve" {
			t.Fatalf("channel reply = %v, want name=eve", r)
		}
	case <-time.After(100 * time.Millisecond):
		t.Fatal("reply channel not written")
	}
}

func TestPersistent_EmitUnsupported(t *testing.T) {
	udsf := newMemUDSF(t)
	sc := newStateClient(t, udsf.srv.URL)

	h := func(st fsm.State, ev fsm.Event) fsm.Action {
		return fsm.Action{
			Next: &ueState{Name: "frank", Step: 1},
			Emit: []fsm.Event{{Type: evNoop}},
		}
	}
	d := newDispatcher(t, sc, h, nil)

	_, err := d.Dispatch(context.Background(), "supi-006", fsm.Event{Type: evEmit})
	if !errors.Is(err, fsm.ErrEmitUnsupported) {
		t.Fatalf("err = %v, want ErrEmitUnsupported", err)
	}
	// Even on the error, the state write must have happened first.
	if !udsf.has("amf", "ue-ctx", "supi-006") {
		t.Fatal("state should still have been persisted before the Emit error")
	}
}

// --- scheduler integration ---

type fakeScheduler struct {
	mu    sync.Mutex
	calls []struct {
		entity string
		op     fsm.TimerOp
	}
	err error
}

func (s *fakeScheduler) Arm(_ context.Context, entityKey string, op fsm.TimerOp) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.calls = append(s.calls, struct {
		entity string
		op     fsm.TimerOp
	}{entityKey, op})
	return s.err
}

func TestPersistent_TimersWithoutScheduler_Errors(t *testing.T) {
	udsf := newMemUDSF(t)
	sc := newStateClient(t, udsf.srv.URL)

	h := func(st fsm.State, ev fsm.Event) fsm.Action {
		return fsm.Action{
			Next: &ueState{Name: "g", Step: 1},
			Timers: []fsm.TimerOp{{
				ID:     "T3560",
				After:  6 * time.Second,
				OnFire: fsm.Event{Type: evNoop},
			}},
		}
	}
	d := newDispatcher(t, sc, h, nil)

	_, err := d.Dispatch(context.Background(), "supi-007", fsm.Event{Type: evArmTimer})
	if !errors.Is(err, fsm.ErrSchedulerRequired) {
		t.Fatalf("err = %v, want ErrSchedulerRequired", err)
	}
	if !udsf.has("amf", "ue-ctx", "supi-007") {
		t.Fatal("state should still have been persisted before the scheduler error")
	}
}

func TestPersistent_TimersWithScheduler_Armed(t *testing.T) {
	udsf := newMemUDSF(t)
	sc := newStateClient(t, udsf.srv.URL)
	sched := &fakeScheduler{}

	h := func(st fsm.State, ev fsm.Event) fsm.Action {
		return fsm.Action{
			Next: &ueState{Name: "h", Step: 1},
			Timers: []fsm.TimerOp{{
				ID:     "T3550",
				After:  6 * time.Second,
				OnFire: fsm.Event{Type: evNoop},
			}},
		}
	}
	d := newDispatcher(t, sc, h, sched)

	_, err := d.Dispatch(context.Background(), "supi-008", fsm.Event{Type: evArmTimer})
	if err != nil {
		t.Fatalf("Dispatch: %v", err)
	}
	sched.mu.Lock()
	defer sched.mu.Unlock()
	if len(sched.calls) != 1 {
		t.Fatalf("scheduler call count = %d, want 1", len(sched.calls))
	}
	if sched.calls[0].entity != "supi-008" || sched.calls[0].op.ID != "T3550" {
		t.Fatalf("scheduler got entity=%s op=%s, want supi-008/T3550",
			sched.calls[0].entity, sched.calls[0].op.ID)
	}
}

// --- concurrency ---

func TestPersistent_PerEntitySerial(t *testing.T) {
	udsf := newMemUDSF(t)
	sc := newStateClient(t, udsf.srv.URL)

	// Handler increments Step ONLY on evAdvance. Without per-entity
	// serialisation, two goroutines reading-modifying-writing the
	// same key would race and lose increments.
	h := func(st fsm.State, ev fsm.Event) fsm.Action {
		u := st.(*ueState)
		if ev.Type == evAdvance {
			return fsm.Action{Next: &ueState{Name: "race", Step: u.Step + 1}}
		}
		return fsm.Action{}
	}
	d := newDispatcher(t, sc, h, nil)

	const goroutines = 8
	const perGoroutine = 25
	var wg sync.WaitGroup
	wg.Add(goroutines)
	for i := 0; i < goroutines; i++ {
		go func() {
			defer wg.Done()
			for j := 0; j < perGoroutine; j++ {
				if _, err := d.Dispatch(context.Background(), "supi-race", fsm.Event{Type: evAdvance}); err != nil {
					t.Errorf("Dispatch: %v", err)
					return
				}
			}
		}()
	}
	wg.Wait()

	rec, err := sc.GetRecord(context.Background(), "amf", "ue-ctx", "supi-race")
	if err != nil {
		t.Fatalf("GetRecord: %v", err)
	}
	var got ueState
	if err := json.Unmarshal(rec.Body, &got); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if got.Step != goroutines*perGoroutine {
		t.Fatalf("Step = %d, want %d (per-entity serialisation broken — events were lost to a race)",
			got.Step, goroutines*perGoroutine)
	}
}

func TestPersistent_DifferentEntities_Independent(t *testing.T) {
	udsf := newMemUDSF(t)
	sc := newStateClient(t, udsf.srv.URL)

	h := func(st fsm.State, ev fsm.Event) fsm.Action {
		u := st.(*ueState)
		return fsm.Action{Next: &ueState{Name: u.Name, Step: u.Step + 1}}
	}
	d := newDispatcher(t, sc, h, nil)

	// Two distinct entities should not contend.
	var wg sync.WaitGroup
	wg.Add(2)
	for _, key := range []string{"supi-A", "supi-B"} {
		go func() {
			defer wg.Done()
			for j := 0; j < 20; j++ {
				if _, err := d.Dispatch(context.Background(), key, fsm.Event{Type: evAdvance}); err != nil {
					t.Errorf("%s: %v", key, err)
					return
				}
			}
		}()
	}
	wg.Wait()

	for _, key := range []string{"supi-A", "supi-B"} {
		rec, err := sc.GetRecord(context.Background(), "amf", "ue-ctx", key)
		if err != nil {
			t.Fatalf("%s: GetRecord: %v", key, err)
		}
		var got ueState
		_ = json.Unmarshal(rec.Body, &got)
		if got.Step != 20 {
			t.Fatalf("%s Step = %d, want 20", key, got.Step)
		}
	}
}

func TestPersistent_ContextCancellation(t *testing.T) {
	udsf := newMemUDSF(t)
	sc := newStateClient(t, udsf.srv.URL)

	h := func(st fsm.State, ev fsm.Event) fsm.Action {
		return fsm.Action{Next: &ueState{Name: "x", Step: 1}}
	}
	d := newDispatcher(t, sc, h, nil)

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	_, err := d.Dispatch(ctx, "supi-cancel", fsm.Event{Type: evAdvance})
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("err = %v, want context.Canceled", err)
	}
}

func TestPersistent_Validate(t *testing.T) {
	udsf := newMemUDSF(t)
	sc := newStateClient(t, udsf.srv.URL)

	tests := []struct {
		name string
		cfg  fsm.PersistentConfig
		want string
	}{
		{"no state", fsm.PersistentConfig{Realm: "r", Storage: "s", Codec: ueCodec{}, Handler: func(fsm.State, fsm.Event) fsm.Action { return fsm.Action{} }, Initial: &ueState{}}, "State is nil"},
		{"no realm", fsm.PersistentConfig{State: sc, Storage: "s", Codec: ueCodec{}, Handler: func(fsm.State, fsm.Event) fsm.Action { return fsm.Action{} }, Initial: &ueState{}}, "Realm is empty"},
		{"no storage", fsm.PersistentConfig{State: sc, Realm: "r", Codec: ueCodec{}, Handler: func(fsm.State, fsm.Event) fsm.Action { return fsm.Action{} }, Initial: &ueState{}}, "Storage is empty"},
		{"no codec", fsm.PersistentConfig{State: sc, Realm: "r", Storage: "s", Handler: func(fsm.State, fsm.Event) fsm.Action { return fsm.Action{} }, Initial: &ueState{}}, "Codec is nil"},
		{"no handler", fsm.PersistentConfig{State: sc, Realm: "r", Storage: "s", Codec: ueCodec{}, Initial: &ueState{}}, "Handler is nil"},
		{"no initial", fsm.PersistentConfig{State: sc, Realm: "r", Storage: "s", Codec: ueCodec{}, Handler: func(fsm.State, fsm.Event) fsm.Action { return fsm.Action{} }}, "Initial is nil"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			_, err := fsm.NewPersistentDispatcher(tc.cfg)
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("err = %v, want substring %q", err, tc.want)
			}
		})
	}
}

func TestPersistent_EmptyEntityKey(t *testing.T) {
	udsf := newMemUDSF(t)
	sc := newStateClient(t, udsf.srv.URL)

	h := func(st fsm.State, ev fsm.Event) fsm.Action { return fsm.Action{} }
	d := newDispatcher(t, sc, h, nil)

	_, err := d.Dispatch(context.Background(), "", fsm.Event{Type: evAdvance})
	if !errors.Is(err, fsm.ErrEntityKeyEmpty) {
		t.Fatalf("err = %v, want ErrEntityKeyEmpty", err)
	}
}
