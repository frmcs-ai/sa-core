// Copyright (c) 2026 MakeMyTechnology. All rights reserved.

package server_test

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"

	gen "github.com/makemytechnology/mmt-studio-core/codecs/gen/sbi/nausf_ueauthentication"
	nudmgen "github.com/makemytechnology/mmt-studio-core/codecs/gen/sbi/nudm_ueau"
	"github.com/makemytechnology/mmt-studio-core/nf/ausf/internal/client"
	"github.com/makemytechnology/mmt-studio-core/nf/ausf/internal/server"
	"github.com/makemytechnology/mmt-studio-core/platform/state"
)

// fakeUDM satisfies server.UDMClient for unit tests.
type fakeUDM struct {
	mu       sync.Mutex
	av       client.AV
	avErr    error
	confErr  error
	confCall struct {
		supi, snName string
		success      bool
	}
	gotSupiOrSuci string
	gotResync     *client.ResyncInfo
}

func (f *fakeUDM) GenerateAuthData(_ context.Context, supiOrSuci, _ string, resync *client.ResyncInfo) (client.AV, error) {
	f.gotSupiOrSuci = supiOrSuci
	f.gotResync = resync
	if f.avErr != nil {
		return client.AV{}, f.avErr
	}
	return f.av, nil
}

func (f *fakeUDM) ConfirmAuth(_ context.Context, supi, snName string, _ uuid.UUID, success bool) error {
	f.mu.Lock()
	f.confCall.supi = supi
	f.confCall.snName = snName
	f.confCall.success = success
	f.mu.Unlock()
	return f.confErr
}

// fakeState mocks platform/state.Client. In-memory map keyed by
// "realm/storage/recordId".
type fakeState struct {
	mu      sync.Mutex
	records map[string]state.Record
	putErr  error
	getErr  error
}

func newFakeState() *fakeState {
	return &fakeState{records: map[string]state.Record{}}
}

func (s *fakeState) key(realm, storage, recordID string) string {
	return realm + "/" + storage + "/" + recordID
}

func (s *fakeState) PutRecord(_ context.Context, realm, storage, recordID string, r state.Record) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.putErr != nil {
		return s.putErr
	}
	cp := state.Record{
		Body:        append([]byte(nil), r.Body...),
		ContentType: r.ContentType,
		Tags:        r.Tags,
		TTL:         r.TTL,
		SchemaID:    r.SchemaID,
	}
	s.records[s.key(realm, storage, recordID)] = cp
	return nil
}

func (s *fakeState) GetRecord(_ context.Context, realm, storage, recordID string) (state.Record, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.getErr != nil {
		return state.Record{}, s.getErr
	}
	r, ok := s.records[s.key(realm, storage, recordID)]
	if !ok {
		return state.Record{}, state.ErrNotFound
	}
	return r, nil
}

func (s *fakeState) DeleteRecord(_ context.Context, realm, storage, recordID string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.records[s.key(realm, storage, recordID)]; !ok {
		return state.ErrNotFound
	}
	delete(s.records, s.key(realm, storage, recordID))
	return nil
}

func newTestServer(t *testing.T, udm *fakeUDM, st *fakeState) *httptest.Server {
	t.Helper()
	h := server.New(udm, st, uuid.New(), nil)
	srv := httptest.NewServer(server.Router(h))
	t.Cleanup(srv.Close)
	return srv
}

// fixedAV returns a deterministic AV the fakeUDM can hand back.
func fixedAV() client.AV {
	rand := bytes.Repeat([]byte{0xAA}, 16)
	autn := bytes.Repeat([]byte{0xBB}, 16)
	xres := bytes.Repeat([]byte{0xCC}, 16)
	kausf := bytes.Repeat([]byte{0xDD}, 32)
	return client.AV{
		AvType:   "5G_HE_AKA",
		RAND:     rand,
		AUTN:     autn,
		XresStar: xres,
		KAUSF:    kausf,
	}
}

func expectedHXRES(av client.AV) []byte {
	h := sha256.New()
	h.Write(av.RAND)
	h.Write(av.XresStar)
	return h.Sum(nil)[:16]
}

func TestPostUeAuthentications_HappyPath(t *testing.T) {
	udm := &fakeUDM{av: fixedAV()}
	st := newFakeState()
	srv := newTestServer(t, udm, st)

	body := gen.AuthenticationInfo{
		SupiOrSuci:         "imsi-001010000000001",
		ServingNetworkName: "5G:mnc012.mcc345.3gppnetwork.org",
	}
	blob, _ := json.Marshal(body)
	resp, err := http.Post(srv.URL+"/ue-authentications", "application/json", bytes.NewReader(blob))
	if err != nil {
		t.Fatalf("post: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("status=%d, want 201", resp.StatusCode)
	}
	if loc := resp.Header.Get("Location"); loc == "" {
		t.Error("Location header missing")
	}
	var ctx gen.UEAuthenticationCtx
	if err := json.NewDecoder(resp.Body).Decode(&ctx); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if ctx.AuthType != "5G_AKA" {
		t.Errorf("authType=%q, want 5G_AKA", ctx.AuthType)
	}
	if ctx.N5gAuthData == nil {
		t.Fatal("5gAuthData missing")
	}
	if !bytes.Equal(ctx.N5gAuthData.Rand, udm.av.RAND) {
		t.Error("RAND not echoed")
	}
	if !bytes.Equal(ctx.N5gAuthData.HxresStar, expectedHXRES(udm.av)) {
		t.Errorf("HXRES*=%x, want %x", ctx.N5gAuthData.HxresStar, expectedHXRES(udm.av))
	}
	// AuthCtx is persisted in UDSF.
	if _, ok := st.records[st.key("ausf", "auth-ctx", "imsi-001010000000001")]; !ok {
		t.Error("AuthCtx not persisted in UDSF")
	}
}

// TestPostUeAuthentications_ForwardsSUCI: the AUSF is identity-agnostic
// and forwards a SUCI to the UDM (whose SIDF de-conceals it) rather
// than rejecting it.
func TestPostUeAuthentications_ForwardsSUCI(t *testing.T) {
	udm := &fakeUDM{av: fixedAV()}
	srv := newTestServer(t, udm, newFakeState())
	const suci = "suci-0-001-01-0-0-0-0123456789"
	body, _ := json.Marshal(gen.AuthenticationInfo{
		SupiOrSuci:         suci,
		ServingNetworkName: "5G:mnc012.mcc345.3gppnetwork.org",
	})
	resp, err := http.Post(srv.URL+"/ue-authentications", "application/json", bytes.NewReader(body))
	if err != nil {
		t.Fatalf("post: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("status=%d, want 201 (SUCI forwarded to UDM)", resp.StatusCode)
	}
	if udm.gotSupiOrSuci != suci {
		t.Errorf("UDM got %q, want the SUCI forwarded verbatim", udm.gotSupiOrSuci)
	}
}

// TestPostUeAuthentications_ForwardsResync: on a sync failure the AUSF
// forwards the UE's AUTS/RAND to the UDM instead of 501ing.
func TestPostUeAuthentications_ForwardsResync(t *testing.T) {
	udm := &fakeUDM{av: fixedAV()}
	srv := newTestServer(t, udm, newFakeState())
	rand := make([]byte, 16)
	auts := make([]byte, 14)
	body, _ := json.Marshal(gen.AuthenticationInfo{
		SupiOrSuci:            "imsi-001010000000001",
		ServingNetworkName:    "5G:mnc012.mcc345.3gppnetwork.org",
		ResynchronizationInfo: &nudmgen.ResynchronizationInfo{Rand: rand, Auts: auts},
	})
	resp, err := http.Post(srv.URL+"/ue-authentications", "application/json", bytes.NewReader(body))
	if err != nil {
		t.Fatalf("post: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("status=%d, want 201", resp.StatusCode)
	}
	if udm.gotResync == nil {
		t.Fatal("re-sync info was not forwarded to the UDM")
	}
	if len(udm.gotResync.AUTS) != 14 {
		t.Errorf("forwarded AUTS len=%d, want 14", len(udm.gotResync.AUTS))
	}
}

func TestPostUeAuthentications_UDMUserNotFound(t *testing.T) {
	udm := &fakeUDM{avErr: client.ErrNotFound}
	srv := newTestServer(t, udm, newFakeState())
	body, _ := json.Marshal(gen.AuthenticationInfo{
		SupiOrSuci:         "imsi-001010000000001",
		ServingNetworkName: "5G:mnc012.mcc345.3gppnetwork.org",
	})
	resp, err := http.Post(srv.URL+"/ue-authentications", "application/json", bytes.NewReader(body))
	if err != nil {
		t.Fatalf("post: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusNotFound {
		t.Errorf("status=%d, want 404", resp.StatusCode)
	}
	var problem struct {
		Status *int    `json:"status"`
		Cause  *string `json:"cause"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&problem); err != nil {
		t.Fatalf("decode ProblemDetails: %v", err)
	}
	if problem.Status == nil || *problem.Status != http.StatusNotFound {
		t.Errorf("ProblemDetails.status=%v, want 404", problem.Status)
	}
	if problem.Cause == nil || *problem.Cause != "USER_NOT_FOUND" {
		t.Errorf("ProblemDetails.cause=%v, want USER_NOT_FOUND", problem.Cause)
	}
}

func TestPostUeAuthentications_UDMNotImplemented(t *testing.T) {
	udm := &fakeUDM{avErr: client.ErrNotImplemented}
	srv := newTestServer(t, udm, newFakeState())
	body, _ := json.Marshal(gen.AuthenticationInfo{
		SupiOrSuci:         "imsi-001010000000001",
		ServingNetworkName: "5G:mnc012.mcc345.3gppnetwork.org",
	})
	resp, err := http.Post(srv.URL+"/ue-authentications", "application/json", bytes.NewReader(body))
	if err != nil {
		t.Fatalf("post: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusNotImplemented {
		t.Errorf("status=%d, want 501", resp.StatusCode)
	}
}

func TestPutAuthConfirmation_Success(t *testing.T) {
	udm := &fakeUDM{av: fixedAV()}
	st := newFakeState()
	srv := newTestServer(t, udm, st)

	// First issue an AuthCtx via POST.
	postBody, _ := json.Marshal(gen.AuthenticationInfo{
		SupiOrSuci:         "imsi-001010000000001",
		ServingNetworkName: "5G:mnc012.mcc345.3gppnetwork.org",
	})
	postResp, _ := http.Post(srv.URL+"/ue-authentications", "application/json", bytes.NewReader(postBody))
	_ = postResp.Body.Close()

	// PUT with the matching XRES* (same bytes the UDM minted).
	confBody, _ := json.Marshal(gen.ConfirmationData{ResStar: &udm.av.XresStar})
	req, _ := http.NewRequest(http.MethodPut,
		srv.URL+"/ue-authentications/imsi-001010000000001/5g-aka-confirmation",
		bytes.NewReader(confBody))
	req.Header.Set("Content-Type", "application/json")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("put: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status=%d, want 200", resp.StatusCode)
	}
	var out gen.ConfirmationDataResponse
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if out.AuthResult != gen.AUTHENTICATIONSUCCESS {
		t.Errorf("authResult=%q, want AUTHENTICATION_SUCCESS", out.AuthResult)
	}
	if out.Kseaf == nil || len(*out.Kseaf) != 32 {
		t.Errorf("KSEAF missing or wrong length")
	}
	if out.Supi == nil || string(*out.Supi) != "imsi-001010000000001" {
		t.Errorf("SUPI not returned: %v", out.Supi)
	}

	// AuthCtx was deleted (one-shot).
	if _, ok := st.records[st.key("ausf", "auth-ctx", "imsi-001010000000001")]; ok {
		t.Error("AuthCtx should have been deleted after confirmation")
	}

	// ConfirmAuth was posted upstream with success=true.
	if !udm.confCall.success || udm.confCall.supi != "imsi-001010000000001" {
		t.Errorf("upstream ConfirmAuth not called correctly: %+v", udm.confCall)
	}
}

func TestPutAuthConfirmation_Failure(t *testing.T) {
	udm := &fakeUDM{av: fixedAV()}
	st := newFakeState()
	srv := newTestServer(t, udm, st)

	postBody, _ := json.Marshal(gen.AuthenticationInfo{
		SupiOrSuci:         "imsi-001010000000001",
		ServingNetworkName: "5G:mnc012.mcc345.3gppnetwork.org",
	})
	_, _ = http.Post(srv.URL+"/ue-authentications", "application/json", bytes.NewReader(postBody))

	// PUT with a WRONG RES* — mismatch should produce AUTHENTICATION_FAILURE.
	wrong := bytes.Repeat([]byte{0x00}, 16)
	confBody, _ := json.Marshal(gen.ConfirmationData{ResStar: &wrong})
	req, _ := http.NewRequest(http.MethodPut,
		srv.URL+"/ue-authentications/imsi-001010000000001/5g-aka-confirmation",
		bytes.NewReader(confBody))
	req.Header.Set("Content-Type", "application/json")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("do: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status=%d, want 200 (failure is a normal response)", resp.StatusCode)
	}
	var out gen.ConfirmationDataResponse
	_ = json.NewDecoder(resp.Body).Decode(&out)
	if out.AuthResult != gen.AUTHENTICATIONFAILURE {
		t.Errorf("authResult=%q, want AUTHENTICATION_FAILURE", out.AuthResult)
	}
	if out.Kseaf != nil {
		t.Error("KSEAF MUST NOT leak on failure")
	}
}

func TestPutAuthConfirmation_ContextNotFound(t *testing.T) {
	udm := &fakeUDM{av: fixedAV()}
	st := newFakeState()
	srv := newTestServer(t, udm, st)

	// Skip POST — context was never created.
	confBody, _ := json.Marshal(func() gen.ConfirmationData {
		rs := bytes.Repeat([]byte{0xCC}, 16)
		return gen.ConfirmationData{ResStar: &rs}
	}())
	req, _ := http.NewRequest(http.MethodPut,
		srv.URL+"/ue-authentications/imsi-001010000000001/5g-aka-confirmation",
		bytes.NewReader(confBody))
	req.Header.Set("Content-Type", "application/json")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("do: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusNotFound {
		t.Errorf("status=%d, want 404 (expired/unknown)", resp.StatusCode)
	}
	var pd struct {
		Cause string `json:"cause"`
	}
	_ = json.NewDecoder(resp.Body).Decode(&pd)
	if pd.Cause != "AUTH_CONTEXT_NOT_FOUND" {
		t.Errorf("cause=%q, want AUTH_CONTEXT_NOT_FOUND", pd.Cause)
	}
}

func TestPostUeAuthentications_RejectsBadInputs(t *testing.T) {
	srv := newTestServer(t, &fakeUDM{av: fixedAV()}, newFakeState())
	cases := []struct {
		name string
		body string
		want int
	}{
		{"empty body", `{}`, http.StatusBadRequest},
		{"missing snName", `{"supiOrSuci":"imsi-001010000000001"}`, http.StatusBadRequest},
		{"missing supi", `{"servingNetworkName":"5G:mnc012.mcc345.3gppnetwork.org"}`, http.StatusBadRequest},
		{"non-SUPI/SUCI", `{"supiOrSuci":"nai-user@example.org","servingNetworkName":"5G:mnc012.mcc345.3gppnetwork.org"}`, http.StatusBadRequest},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			resp, err := http.Post(srv.URL+"/ue-authentications", "application/json", bytes.NewReader([]byte(tc.body)))
			if err != nil {
				t.Fatalf("post: %v", err)
			}
			defer resp.Body.Close()
			if resp.StatusCode != tc.want {
				t.Errorf("status=%d, want %d", resp.StatusCode, tc.want)
			}
		})
	}
}

func TestPostUeAuthentications_TTLOnAuthCtx(t *testing.T) {
	udm := &fakeUDM{av: fixedAV()}
	st := newFakeState()
	srv := newTestServer(t, udm, st)

	body, _ := json.Marshal(gen.AuthenticationInfo{
		SupiOrSuci:         "imsi-001010000000001",
		ServingNetworkName: "5G:mnc012.mcc345.3gppnetwork.org",
	})
	resp, err := http.Post(srv.URL+"/ue-authentications", "application/json", bytes.NewReader(body))
	if err != nil {
		t.Fatalf("post: %v", err)
	}
	_ = resp.Body.Close()

	rec, ok := st.records[st.key("ausf", "auth-ctx", "imsi-001010000000001")]
	if !ok {
		t.Fatal("AuthCtx not persisted")
	}
	if rec.TTL.IsZero() {
		t.Error("TTL not set")
	}
	expected := 30 * time.Second
	delta := time.Until(rec.TTL)
	if delta < expected-time.Second || delta > expected+time.Second {
		t.Errorf("TTL window=%v, want ~%v", delta, expected)
	}
}

// Don't import errors just for satisfying vet — silence here.
var _ = errors.New
