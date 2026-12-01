// Copyright (c) 2026 MakeMyTechnology. All rights reserved.

// dispatchrig_test.go — a dispatcher-level test rig: a real
// gmm.Dispatcher wired to an in-memory Nudsf-DR fake (HTTP, same wire
// the platform/state client speaks) and an httptest AUSF, so the
// Dispatch* surfaces that mix UDSF I/O with pure handlers can be
// exercised without Valkey/etcd. The pure-handler suites stay the
// primary transition tests; this rig covers the sequencing glue
// (admin AN release, TMSI-resolved Service Request, AUTS resync).
package gmm

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"

	"github.com/makemytechnology/mmt-studio-core/platform/sbihttp"
	"sync"
	"testing"
	"time"

	"github.com/makemytechnology/mmt-studio-core/internal/crypto/mmt_crypto"
	"github.com/makemytechnology/mmt-studio-core/nf/amf/internal/nausf"
	"github.com/makemytechnology/mmt-studio-core/nf/amf/internal/nsmf"
	"github.com/makemytechnology/mmt-studio-core/platform/state"
)

// memUDSF is a minimal in-memory Nudsf-DR: records keyed by URL path,
// echoing stored RecordBody JSON back on GET (the PUT and GET bodies
// share the shape, so verbatim echo is faithful).
type memUDSF struct {
	mu   sync.Mutex
	recs map[string][]byte
	srv  *httptest.Server
}

func newMemUDSF(t *testing.T) *memUDSF {
	t.Helper()
	m := &memUDSF{recs: make(map[string][]byte)}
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
				w.WriteHeader(http.StatusOK)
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

func newRigStateClient(t *testing.T, endpoint string) *state.Client {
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
	return sc
}

// fakeAUSF scripts POST /nausf-auth/v1/ue-authentications. It records
// whether resynchronizationInfo accompanied the request and serves a
// canned 5G-AKA vector.
type fakeAUSF struct {
	srv *httptest.Server

	mu         sync.Mutex
	calls      int
	lastResync map[string]any
	failStatus int // non-zero → answer this status instead
	failCause  string
}

func newFakeAUSF(t *testing.T) *fakeAUSF {
	t.Helper()
	f := &fakeAUSF{}
	f.srv = httptest.NewServer(sbihttp.H2C(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body map[string]any
		_ = json.NewDecoder(r.Body).Decode(&body)
		f.mu.Lock()
		f.calls++
		f.lastResync = nil
		if ri, ok := body["resynchronizationInfo"].(map[string]any); ok {
			f.lastResync = ri
		}
		fail := f.failStatus
		cause := f.failCause
		n := f.calls
		f.mu.Unlock()
		if fail != 0 {
			if cause != "" {
				w.Header().Set("Content-Type", "application/problem+json")
			}
			w.WriteHeader(fail)
			if cause != "" {
				_ = json.NewEncoder(w).Encode(map[string]any{
					"status": fail,
					"cause":  cause,
				})
			}
			return
		}
		rand16 := make([]byte, 16)
		rand16[0] = byte(n) // distinguishable per mint
		resp := map[string]any{
			"authType": "5G_AKA",
			"5gAuthData": map[string]any{
				"rand":      rand16,
				"autn":      make([]byte, 16),
				"hxresStar": make([]byte, 16),
			},
			"_links": map[string]any{
				"5g-aka": map[string]any{
					"href": fmt.Sprintf("/nausf-auth/v1/ue-authentications/ctx-%d/5g-aka-confirmation", n),
				},
			},
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusCreated)
		_ = json.NewEncoder(w).Encode(resp)
	})))
	t.Cleanup(f.srv.Close)
	return f
}

func (f *fakeAUSF) resyncSeen() map[string]any {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.lastResync
}

// fakeNsmf records the SM-context calls the dispatcher makes.
type fakeNsmf struct {
	mu          sync.Mutex
	upCnx       []string  // "<ref>:<state>"
	n1          []n1Relay // uplink 5GSM relayed via UpdateSMContextN1
	n2          []string  // refs that got UpdateSMContextN2
	n2Modify    []string  // "<ref>:<failed>" from UpdateSMContextN2Modify
	released    []string
	n1Err       error // when set, UpdateSMContextN1 returns it
	createErr   error // when set, CreateSMContext returns the specified 29.502 failure
	createCalls int
}

// n1Relay captures one UpdateSMContextN1 call for assertions.
type n1Relay struct {
	ref string
	n1  []byte
}

func (f *fakeNsmf) CreateSMContext(context.Context, nsmf.CreateParams) (*nsmf.CreateResult, error) {
	f.createCalls++
	if f.createErr != nil {
		return nil, f.createErr
	}
	return nil, fmt.Errorf("not implemented")
}
func (f *fakeNsmf) ReleaseSMContext(_ context.Context, ref string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.released = append(f.released, ref)
	return nil
}
func (f *fakeNsmf) UpdateSMContextN1(_ context.Context, ref string, n1 []byte) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.n1Err != nil {
		return f.n1Err
	}
	f.n1 = append(f.n1, n1Relay{ref: ref, n1: append([]byte(nil), n1...)})
	return nil
}
func (f *fakeNsmf) UpdateSMContextN2(_ context.Context, ref string, _ []byte) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.n2 = append(f.n2, ref)
	return nil
}
func (f *fakeNsmf) UpdateSMContextN2Modify(_ context.Context, ref string, _ []byte, failed bool) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.n2Modify = append(f.n2Modify, fmt.Sprintf("%s:%t", ref, failed))
	return nil
}
func (f *fakeNsmf) UpdateSMContextUpCnx(_ context.Context, ref, state string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.upCnx = append(f.upCnx, ref+":"+state)
	return nil
}

// fakeANSignal records the AN-release UE CONTEXT RELEASE COMMAND send.
type fakeANSignal struct {
	mu     sync.Mutex
	calls  []string // "<gnbHex>/<amfID>/<ranID>"
	sendFn func() error
}

func (f *fakeANSignal) SendANReleaseCommand(gnbHex string, amfID, ranID int64) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls = append(f.calls, fmt.Sprintf("%s/%d/%d", gnbHex, amfID, ranID))
	if f.sendFn != nil {
		return f.sendFn()
	}
	return nil
}

// rig bundles the wired dispatcher + fakes.
type rig struct {
	d    *Dispatcher
	st   *state.Client
	ausf *fakeAUSF
	nsmf *fakeNsmf
	an   *fakeANSignal
}

func newRig(t *testing.T) *rig {
	t.Helper()
	mem := newMemUDSF(t)
	st := newRigStateClient(t, mem.srv.URL)
	ausf := newFakeAUSF(t)
	ausfCli, err := nausf.New(nausf.Config{Endpoint: ausf.srv.URL})
	if err != nil {
		t.Fatalf("nausf.New: %v", err)
	}
	fn := &fakeNsmf{}
	cfg := Config{
		State: st,
		NASCodec: NASEncoder{
			EncodeRegistrationReject: func(cause uint8) ([]byte, error) {
				return []byte{0x7E, 0x00, 0x44, cause}, nil
			},
			EncodeAuthenticationRequest: func(ngKSI uint8, abba, rand, autn []byte) ([]byte, error) {
				out := []byte{0x7E, 0x00, 0x56, ngKSI}
				out = append(out, rand...)
				return out, nil
			},
			DecodeAuthenticationResponse: func(p []byte) ([]byte, error) { return p, nil },
		},
		Nausf:              ausfCli,
		Nsmf:               fn,
		Scheduler:          nopScheduler{},
		ServingNetworkName: "5G:mnc039.mcc202.3gppnetwork.org",
		ABBA:               []byte{0x00, 0x00},
		GUTIPLMN:           []byte{0x02, 0xF8, 0x39},
	}
	d, err := New(cfg)
	if err != nil {
		t.Fatalf("gmm.New: %v", err)
	}
	an := &fakeANSignal{}
	d.SetANReleaseSignaller(an)
	return &rig{d: d, st: st, ausf: ausf, nsmf: fn, an: an}
}

// seedUE persists a UECtx record directly (bypassing the FSM, as the
// pure-handler suites already prove the transitions that build it).
func (r *rig) seedUE(t *testing.T, u *UECtx) {
	t.Helper()
	body, err := (Codec{}).Marshal(u)
	if err != nil {
		t.Fatalf("marshal UECtx: %v", err)
	}
	if err := r.st.PutRecord(context.Background(), "amf", "ue-ctx",
		RecordIDFor(u.AMFUENGAPID), state.Record{Body: body, ContentType: "application/json"}); err != nil {
		t.Fatalf("seed UECtx: %v", err)
	}
}

func (r *rig) loadUE(t *testing.T, amfUeNgapID int64) *UECtx {
	t.Helper()
	u, err := LoadUECtx(context.Background(), r.st, amfUeNgapID)
	if err != nil {
		t.Fatalf("load UECtx: %v", err)
	}
	return u
}

// securedRegisteredUE returns a REGISTERED UE with a full NAS
// security context (real NIA2/NEA2 keys) so uplink secured PDUs can
// be built with wrapUplinkForTest.
func securedRegisteredUE(t *testing.T) *UECtx {
	t.Helper()
	u := registeredUE()
	u.KAMF = make([]byte, 32)
	for i := range u.KAMF {
		u.KAMF[i] = byte(i)
	}
	knasInt, knasEnc, err := DeriveNASKeys(u.KAMF, AlgIDNIA2, AlgIDNEA2)
	if err != nil {
		t.Fatalf("DeriveNASKeys: %v", err)
	}
	u.IntAlgID, u.EncAlgID = AlgIDNIA2, AlgIDNEA2
	u.KNASint, u.KNASenc = knasInt, knasEnc
	u.ULCount, u.DLCount = 3, 4
	return u
}

// wrapUplinkForTest is the UE-side counterpart of WrapDownlinkSecure
// (direction = uplink), mirroring nf/amf/app_5gaka_test.go's wrapForUE.
func wrapUplinkForTest(t *testing.T, sec *SecurityContext, sht uint8, plain []byte) []byte {
	t.Helper()
	count := sec.ULCount
	inner := plain
	if sht == SHTIntegrityCiphered || sht == SHTIntegrityCipheredNewContext {
		enc, err := mmt_crypto.NEA2(sec.KNASenc, count, nasBearer, DirUplink, plain)
		if err != nil {
			t.Fatalf("NEA2: %v", err)
		}
		inner = enc
	}
	sqn := byte(count & 0xff)
	macInput := append([]byte{sqn}, inner...)
	mac, err := mmt_crypto.NIA2(sec.KNASint, count, nasBearer, DirUplink, macInput)
	if err != nil {
		t.Fatalf("NIA2: %v", err)
	}
	out := []byte{0x7e, sht}
	out = append(out, mac...)
	out = append(out, sqn)
	out = append(out, inner...)
	return out
}
