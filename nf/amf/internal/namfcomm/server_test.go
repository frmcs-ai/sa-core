// Copyright (c) 2026 MakeMyTechnology. All rights reserved.

// server_test.go — the CM-IDLE downlink routing decision in the
// N1N2MessageTransfer receiver: a UE served over 3GPP access is paged
// (TS 24.501 §5.6.2 / TS 38.413 §9.2.5.4), a UE served over non-3GPP
// access (N3IWF) gets the notification procedure instead (TS 24.501
// §5.6.3) — an N3IWF has no paging channel. Both answer the SMF with
// ATTEMPTING_TO_REACH_UE (TS 29.518 §5.2.2.3.1).
package namfcomm

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"

	"github.com/makemytechnology/mmt-studio-core/platform/sbihttp"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/makemytechnology/mmt-studio-core/nf/amf/internal/gmm"
	"github.com/makemytechnology/mmt-studio-core/nf/amf/internal/ngap"
	"github.com/makemytechnology/mmt-studio-core/platform/state"
)

// memUDSF is the same in-memory Nudsf-DR fake the gmm rig uses.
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
			buf := make([]byte, 0, 1024)
			tmp := make([]byte, 4096)
			for {
				n, err := r.Body.Read(tmp)
				buf = append(buf, tmp[:n]...)
				if err != nil {
					break
				}
			}
			m.recs[r.URL.Path] = buf
			w.WriteHeader(http.StatusCreated)
		case http.MethodGet:
			if body, ok := m.recs[r.URL.Path]; ok {
				w.Header().Set("Content-Type", "application/json")
				_, _ = w.Write(body)
				return
			}
			w.WriteHeader(http.StatusNotFound)
		default:
			w.WriteHeader(http.StatusOK)
		}
	})))
	t.Cleanup(m.srv.Close)
	return m
}

func newStateClient(t *testing.T, endpoint string) *state.Client {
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

// noConnDeliverer always reports the UE has no live association.
type noConnDeliverer struct{}

func (noConnDeliverer) DeliverN1N2(ngap.N1N2) error { return ngap.ErrNoUEConn }

// fakePager records PageIdleUE calls.
type fakePager struct {
	mu    sync.Mutex
	calls int
}

func (f *fakePager) PageIdleUE(context.Context, string, []byte) (int, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls++
	return 1, nil
}

// fakeTracker implements PagingTracker + notificationStarter and
// records which surface fired.
type fakeTracker struct {
	mu       sync.Mutex
	paged    []int64
	notified []int64
}

func (f *fakeTracker) DispatchPagingStarted(_ context.Context, id int64) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.paged = append(f.paged, id)
	return nil
}
func (f *fakeTracker) DispatchNotificationStart(_ context.Context, id int64) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.notified = append(f.notified, id)
	return nil
}
func (f *fakeTracker) DispatchSecureN1SM(_ context.Context, _ int64, _ uint8, gsmNAS []byte) ([]byte, error) {
	// This test covers idle routing, not GMM cryptography. Preserve the
	// opaque payload while satisfying the production fail-closed boundary.
	return append([]byte(nil), gsmNAS...), nil
}

func seedUE(t *testing.T, st *state.Client, supi string, u *gmm.UECtx) {
	t.Helper()
	ctx := context.Background()
	idxBody, _ := json.Marshal(gmm.UEIndex{AMFUENGAPID: u.AMFUENGAPID, RANUENGAPID: u.RANUENGAPID})
	if err := st.PutRecord(ctx, "amf", "supi-index", supi, state.Record{
		Body: idxBody, ContentType: "application/json",
	}); err != nil {
		t.Fatalf("seed SUPI index: %v", err)
	}
	body, _ := json.Marshal(u)
	if err := st.PutRecord(ctx, "amf", "ue-ctx", gmm.RecordIDFor(u.AMFUENGAPID), state.Record{
		Body: body, ContentType: "application/json",
	}); err != nil {
		t.Fatalf("seed UECtx: %v", err)
	}
}

func postN1N2(t *testing.T, h *Handlers, supi string) *httptest.ResponseRecorder {
	t.Helper()
	// Minimal multipart/related body: JSON part with an N1 reference.
	const boundary = "b0undary"
	body := "--" + boundary + "\r\n" +
		"Content-Type: application/json\r\n\r\n" +
		`{"n1MessageContainer":{"n1MessageClass":"SM","n1MessageContent":{"contentId":"n1"}},"pduSessionId":5}` + "\r\n" +
		"--" + boundary + "\r\n" +
		"Content-Type: application/vnd.3gpp.5gnas\r\n" +
		"Content-Id: n1\r\n\r\n" +
		"\x2e\x05\x01\xc2" + "\r\n" +
		"--" + boundary + "--\r\n"
	req := httptest.NewRequest(http.MethodPost,
		"/ue-contexts/"+supi+"/n1-n2-messages", strings.NewReader(body))
	req.Header.Set("Content-Type", `multipart/related; boundary="`+boundary+`"`)
	rr := httptest.NewRecorder()
	Router(h).ServeHTTP(rr, req)
	return rr
}

// TestN1N2IdleUE_3GPPIsPaged_Non3GPPIsNotified — the routing
// decision: same handler, same idle UE shape, only the persisted
// access marker differs.
func TestN1N2IdleUE_3GPPIsPaged_Non3GPPIsNotified(t *testing.T) {
	mem := newMemUDSF(t)
	st := newStateClient(t, mem.srv.URL)

	baseUE := func(id int64, non3gpp bool) *gmm.UECtx {
		return &gmm.UECtx{
			State:             gmm.UEStateRegistered,
			AMFUENGAPID:       id,
			RANUENGAPID:       7,
			GNBGlobalIDHex:    "aabbcc",
			GUTITMSI:          []byte{1, 2, 3, 4},
			NonThreeGPPAccess: non3gpp,
		}
	}
	seedUE(t, st, "imsi-1", baseUE(101, false))
	seedUE(t, st, "imsi-2", baseUE(102, true))

	pager := &fakePager{}
	tracker := &fakeTracker{}
	h := New(st, noConnDeliverer{}, pager, tracker, nil)

	// 3GPP UE → paged, T3513 armed, ATTEMPTING_TO_REACH_UE.
	rr := postN1N2(t, h, "imsi-1")
	if rr.Code != http.StatusOK {
		t.Fatalf("status %d, want 200; body %s", rr.Code, rr.Body.String())
	}
	if !strings.Contains(rr.Body.String(), "ATTEMPTING_TO_REACH_UE") {
		t.Fatalf("cause = %s, want ATTEMPTING_TO_REACH_UE", rr.Body.String())
	}
	if pager.calls != 1 || len(tracker.paged) != 1 || tracker.paged[0] != 101 {
		t.Fatalf("3GPP UE: pager=%d paged=%v", pager.calls, tracker.paged)
	}
	if len(tracker.notified) != 0 {
		t.Fatalf("3GPP UE wrongly notified: %v", tracker.notified)
	}

	// Non-3GPP UE → NOTIFICATION procedure, never paged.
	rr2 := postN1N2(t, h, "imsi-2")
	if rr2.Code != http.StatusOK {
		t.Fatalf("status %d, want 200; body %s", rr2.Code, rr2.Body.String())
	}
	if !strings.Contains(rr2.Body.String(), "ATTEMPTING_TO_REACH_UE") {
		t.Fatalf("cause = %s, want ATTEMPTING_TO_REACH_UE", rr2.Body.String())
	}
	if len(tracker.notified) != 1 || tracker.notified[0] != 102 {
		t.Fatalf("non-3GPP UE: notified=%v", tracker.notified)
	}
	if pager.calls != 1 || len(tracker.paged) != 1 {
		t.Fatalf("non-3GPP UE wrongly paged: pager=%d paged=%v", pager.calls, tracker.paged)
	}
}
