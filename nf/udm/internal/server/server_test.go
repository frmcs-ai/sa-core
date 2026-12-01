// Copyright (c) 2026 MakeMyTechnology. All rights reserved.

package server_test

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"

	gen "github.com/makemytechnology/mmt-studio-core/codecs/gen/sbi/nudm_ueau"
	mmtcrypto "github.com/makemytechnology/mmt-studio-core/internal/crypto/mmt_crypto"
	"github.com/makemytechnology/mmt-studio-core/nf/udm/internal/client"
	"github.com/makemytechnology/mmt-studio-core/nf/udm/internal/server"
)

// fakeUDR satisfies the server.UDR interface for unit tests. Lives
// in _test.go so production can't accidentally depend on it.
type fakeUDR struct {
	mu         sync.Mutex
	subs       map[string]client.AuthSub
	getErr     error
	putErr     error
	sqnPuts    []string                     // record of PutSQN calls (just the SQN value)
	authEvents map[string]map[string][]byte // supi → servingNetworkName → raw AuthEvent
}

func (f *fakeUDR) GetAuthSubscription(_ context.Context, supi string) (client.AuthSub, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.getErr != nil {
		return client.AuthSub{}, f.getErr
	}
	s, ok := f.subs[supi]
	if !ok {
		return client.AuthSub{}, client.ErrNotFound
	}
	return s, nil
}

func (f *fakeUDR) PutSQN(_ context.Context, _ string, sqnHex string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.putErr != nil {
		return f.putErr
	}
	f.sqnPuts = append(f.sqnPuts, sqnHex)
	return nil
}

func (f *fakeUDR) PutAuthEvent(_ context.Context, supi, snName string, raw []byte) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.putErr != nil {
		return f.putErr
	}
	if f.authEvents == nil {
		f.authEvents = map[string]map[string][]byte{}
	}
	if f.authEvents[supi] == nil {
		f.authEvents[supi] = map[string][]byte{}
	}
	f.authEvents[supi][snName] = append([]byte(nil), raw...)
	return nil
}

func (f *fakeUDR) authEvent(supi, snName string) ([]byte, bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	raw, ok := f.authEvents[supi][snName]
	return raw, ok
}

func newServer(t *testing.T, udr *fakeUDR) *httptest.Server {
	t.Helper()
	h := server.New(udr, nil, nil)
	srv := httptest.NewServer(server.Router(h))
	t.Cleanup(srv.Close)
	return srv
}

const (
	tsKHex   = "465b5ce8b199b49faa5f0a2ee238a6bc" // TS 35.207 Test Set 1
	tsOPCHex = ""                                 // computed below from K + OP
	tsAMFHex = "b9b9"
	tsSQNHex = "ff9bb4d0b606" // floor: AV will mint with SQN = 0xff9bb4d0b607
)

// computeOPc gets the OPc for TS 35.207 Test Set 1 once (the value
// matches the canonical TS 35.207 expected OPc, "cd63cb71954a9f4e48a5994e37a02baf").
func computeOPc(t *testing.T) string {
	t.Helper()
	return "cd63cb71954a9f4e48a5994e37a02baf"
}

func seedAuthSub(t *testing.T, fake *fakeUDR, supi string) {
	t.Helper()
	fake.subs = map[string]client.AuthSub{
		supi: {
			AuthenticationMethod:          "5G_AKA",
			EncPermanentKey:               tsKHex,
			EncOpcKey:                     computeOPc(t),
			AuthenticationManagementField: tsAMFHex,
			AlgorithmId:                   "milenage",
			SqnHex:                        tsSQNHex,
		},
	}
}

func TestGenerateAuthData_HappyPath(t *testing.T) {
	fake := &fakeUDR{}
	const supi = "imsi-001010000000001"
	seedAuthSub(t, fake, supi)
	srv := newServer(t, fake)

	body := gen.AuthenticationInfoRequest{
		ServingNetworkName: "5G:mnc012.mcc345.3gppnetwork.org",
	}
	blob, _ := json.Marshal(body)
	resp, err := http.Post(srv.URL+"/"+supi+"/security-information/generate-auth-data",
		"application/json", bytes.NewReader(blob))
	if err != nil {
		t.Fatalf("post: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status=%d, want 200", resp.StatusCode)
	}
	var result gen.AuthenticationInfoResult
	if err := json.NewDecoder(resp.Body).Decode(&result); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if result.AuthType != gen.AuthTypeN5GAKA {
		t.Errorf("authType=%q, want 5G_AKA", result.AuthType)
	}
	if result.AuthenticationVector == nil {
		t.Fatal("AV missing")
	}
	av := result.AuthenticationVector
	if string(av.AvType) != "5G_HE_AKA" {
		t.Errorf("avType=%q, want 5G_HE_AKA", av.AvType)
	}
	if len(av.Rand) != 16 {
		t.Errorf("RAND len=%d, want 16", len(av.Rand))
	}
	if len(av.Autn) != 16 {
		t.Errorf("AUTN len=%d, want 16", len(av.Autn))
	}
	if av.XresStar == nil || len(*av.XresStar) != 16 {
		t.Errorf("XRES* missing or wrong length")
	}
	if av.Kausf == nil || len(*av.Kausf) != 32 {
		t.Errorf("KAUSF missing or wrong length")
	}

	// SQN was bumped by 1 and persisted: 0xff9bb4d0b606 + 1 = 0xff9bb4d0b607.
	if got := len(fake.sqnPuts); got != 1 {
		t.Fatalf("expected 1 SQN put, got %d", got)
	}
	if fake.sqnPuts[0] != "FF9BB4D0B607" {
		t.Errorf("SQN put=%q, want FF9BB4D0B607", fake.sqnPuts[0])
	}
}

// TestGenerateAuthData_SUCI_Deconceal proves the SIDF wiring
// (TS 33.501 §6.12.2): a null-scheme SUCI in the path resolves to the
// SUPI, the subscription is found under that SUPI, and the result
// carries the de-concealed SUPI — not the SUCI.
func TestGenerateAuthData_SUCI_Deconceal(t *testing.T) {
	fake := &fakeUDR{}
	const supi = "imsi-001010000000042"
	seedAuthSub(t, fake, supi)
	srv := newServer(t, fake)

	// suci-0-<mcc>-<mnc>-<ri>-<null scheme>-<keyId>-<msin>
	const suci = "suci-0-001-01-0-0-0-0000000042"
	body, _ := json.Marshal(gen.AuthenticationInfoRequest{ServingNetworkName: "5G:mnc012.mcc345.3gppnetwork.org"})
	resp, err := http.Post(srv.URL+"/"+suci+"/security-information/generate-auth-data",
		"application/json", bytes.NewReader(body))
	if err != nil {
		t.Fatalf("post: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status=%d, want 200 (SUCI should resolve to %s)", resp.StatusCode, supi)
	}
	var result gen.AuthenticationInfoResult
	if err := json.NewDecoder(resp.Body).Decode(&result); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if result.Supi == nil || *result.Supi != supi {
		t.Errorf("result.Supi = %v, want %s (de-concealed)", result.Supi, supi)
	}
	if result.AuthenticationVector == nil {
		t.Fatal("AV missing — SUCI path did not mint a vector")
	}
}

// buildAUTS synthesises a valid re-sync token for (k, opc, rand,
// sqnMS): AUTS = (SQN_MS ⊕ AK*) ‖ MAC-S, with AK* = f5* and
// MAC-S = f1*(…, AMF=0x0000) — the USIM's re-sync output (TS 33.102
// §C.3.2). Mutating the returned bytes forges the token.
func buildAUTS(t *testing.T, k, opc, rand, sqnMS []byte) []byte {
	t.Helper()
	m := mmtcrypto.NewMilenage(nil)
	m.SetOPc(opc)
	akStar, err := m.F5Star(k, rand)
	if err != nil {
		t.Fatalf("f5*: %v", err)
	}
	macS, err := m.F1Star(k, rand, sqnMS, []byte{0x00, 0x00})
	if err != nil {
		t.Fatalf("f1*: %v", err)
	}
	auts := make([]byte, 0, 14)
	for i := 0; i < 6; i++ {
		auts = append(auts, sqnMS[i]^akStar[i])
	}
	return append(auts, macS...)
}

// TestGenerateAuthData_Resync proves the SQN synchronisation-failure
// path (TS 33.102 §6.3.5 / §C.3.2): the AUSF re-sends the request with
// ResynchronizationInfo(RAND, AUTS); the UDM recovers SQN_MS, verifies
// its MAC-S, and re-bases the persisted floor to SQN_MS + 1.
func TestGenerateAuthData_Resync(t *testing.T) {
	fake := &fakeUDR{}
	const supi = "imsi-001010000000001"
	seedAuthSub(t, fake, supi)
	srv := newServer(t, fake)

	k, _ := hex.DecodeString(tsKHex)
	opc, _ := hex.DecodeString(computeOPc(t))
	rand := make([]byte, 16)
	for i := range rand {
		rand[i] = byte(i + 1)
	}
	sqnMS := []byte{0x00, 0x00, 0x00, 0x00, 0x00, 0x64} // 100
	auts := buildAUTS(t, k, opc, rand, sqnMS)

	body, _ := json.Marshal(gen.AuthenticationInfoRequest{
		ServingNetworkName:    "5G:mnc012.mcc345.3gppnetwork.org",
		ResynchronizationInfo: &gen.ResynchronizationInfo{Rand: rand, Auts: auts},
	})
	resp, err := http.Post(srv.URL+"/"+supi+"/security-information/generate-auth-data",
		"application/json", bytes.NewReader(body))
	if err != nil {
		t.Fatalf("post: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status=%d, want 200 (re-sync should succeed)", resp.StatusCode)
	}
	// Persisted SQN must be SQN_MS + 1 = 0x65, NOT the stored floor+1.
	if len(fake.sqnPuts) != 1 || fake.sqnPuts[0] != "000000000065" {
		t.Errorf("re-sync SQN floor = %v, want [000000000065]", fake.sqnPuts)
	}
}

// TestGenerateAuthData_Resync_ForgedAUTS proves a tampered AUTS (bad
// MAC-S) is rejected — the SQN it carries must not be trusted.
func TestGenerateAuthData_Resync_ForgedAUTS(t *testing.T) {
	fake := &fakeUDR{}
	const supi = "imsi-001010000000001"
	seedAuthSub(t, fake, supi)
	srv := newServer(t, fake)

	k, _ := hex.DecodeString(tsKHex)
	opc, _ := hex.DecodeString(computeOPc(t))
	rand := make([]byte, 16)
	sqnMS := []byte{0, 0, 0, 0, 0, 0x64}
	auts := buildAUTS(t, k, opc, rand, sqnMS)
	auts[13] ^= 0xFF // corrupt the MAC-S

	body, _ := json.Marshal(gen.AuthenticationInfoRequest{
		ServingNetworkName:    "5G:mnc012.mcc345.3gppnetwork.org",
		ResynchronizationInfo: &gen.ResynchronizationInfo{Rand: rand, Auts: auts},
	})
	resp, err := http.Post(srv.URL+"/"+supi+"/security-information/generate-auth-data",
		"application/json", bytes.NewReader(body))
	if err != nil {
		t.Fatalf("post: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden {
		t.Errorf("forged AUTS status=%d, want 403", resp.StatusCode)
	}
	if len(fake.sqnPuts) != 0 {
		t.Errorf("forged AUTS must not persist an SQN, got %v", fake.sqnPuts)
	}
}

func TestGenerateAuthData_MissingSubscription(t *testing.T) {
	fake := &fakeUDR{subs: map[string]client.AuthSub{}}
	srv := newServer(t, fake)
	body, _ := json.Marshal(gen.AuthenticationInfoRequest{ServingNetworkName: "5G:mnc012.mcc345.3gppnetwork.org"})
	resp, err := http.Post(srv.URL+"/imsi-001010000000999/security-information/generate-auth-data",
		"application/json", bytes.NewReader(body))
	if err != nil {
		t.Fatalf("post: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden {
		t.Errorf("status=%d, want 403", resp.StatusCode)
	}
	var pd struct {
		Cause string `json:"cause"`
	}
	_ = json.NewDecoder(resp.Body).Decode(&pd)
	if pd.Cause != "USER_NOT_FOUND" {
		t.Errorf("cause=%q, want USER_NOT_FOUND", pd.Cause)
	}
}

// TestGenerateAuthData_RejectsMalformedReSync: re-sync IS implemented,
// but a RESYNC_INFO with wrong-length RAND/AUTS is a bad request, not a
// 501 (the happy path is TestGenerateAuthData_Resync).
func TestGenerateAuthData_RejectsMalformedReSync(t *testing.T) {
	fake := &fakeUDR{}
	seedAuthSub(t, fake, "imsi-001010000000001")
	srv := newServer(t, fake)
	body := []byte(`{"servingNetworkName":"5G:mnc012.mcc345.3gppnetwork.org","resynchronizationInfo":{"rand":"AA==","auts":"BB=="}}`)
	resp, err := http.Post(srv.URL+"/imsi-001010000000001/security-information/generate-auth-data",
		"application/json", bytes.NewReader(body))
	if err != nil {
		t.Fatalf("post: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusBadRequest {
		t.Errorf("status=%d, want 400 (malformed AUTS)", resp.StatusCode)
	}
	if len(fake.sqnPuts) != 0 {
		t.Errorf("malformed re-sync must not persist an SQN, got %v", fake.sqnPuts)
	}
}

func TestGenerateAuthData_EAPAKAPrime(t *testing.T) {
	fake := &fakeUDR{}
	const supi = "imsi-001010000000001"
	seedAuthSub(t, fake, supi)
	sub := fake.subs[supi]
	sub.AuthenticationMethod = "EAP_AKA_PRIME"
	fake.subs[supi] = sub
	srv := newServer(t, fake)

	body, _ := json.Marshal(gen.AuthenticationInfoRequest{ServingNetworkName: "5G:mnc012.mcc345.3gppnetwork.org"})
	resp, err := http.Post(srv.URL+"/"+supi+"/security-information/generate-auth-data",
		"application/json", bytes.NewReader(body))
	if err != nil {
		t.Fatalf("post: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status=%d, want 200", resp.StatusCode)
	}
	var result gen.AuthenticationInfoResult
	if err := json.NewDecoder(resp.Body).Decode(&result); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if result.AuthType != gen.AuthType("EAP_AKA_PRIME") {
		t.Fatalf("authType=%v, want EAP_AKA_PRIME", result.AuthType)
	}
	av := result.AuthenticationVector
	if av == nil || av.AvType != gen.AuthenticationVectorAvType("EAP_AKA_PRIME") {
		t.Fatalf("avType wrong: %+v", av)
	}
	if av.CkPrime == nil || len(*av.CkPrime) != 16 || av.IkPrime == nil || len(*av.IkPrime) != 16 {
		t.Fatalf("CK'/IK' missing or wrong length: %+v", av)
	}
	if av.Xres == nil || len(*av.Xres) == 0 {
		t.Fatal("XRES missing for EAP-AKA'")
	}
	if av.XresStar != nil {
		t.Fatal("EAP-AKA' AV must not carry XRES*")
	}
}

func TestGenerateAuthData_MissingServingNetworkName(t *testing.T) {
	fake := &fakeUDR{}
	const supi = "imsi-001010000000001"
	seedAuthSub(t, fake, supi)
	srv := newServer(t, fake)
	body := []byte(`{}`)
	resp, err := http.Post(srv.URL+"/"+supi+"/security-information/generate-auth-data",
		"application/json", bytes.NewReader(body))
	if err != nil {
		t.Fatalf("post: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusBadRequest {
		t.Errorf("status=%d, want 400", resp.StatusCode)
	}
}

// postAuthEvent POSTs one AuthEvent (TS 29.503 §5.4.2.3.2) and returns
// the response.
func postAuthEvent(t *testing.T, srvURL, supi string, ev gen.AuthEvent) *http.Response {
	t.Helper()
	body, _ := json.Marshal(ev)
	resp, err := http.Post(srvURL+"/"+supi+"/auth-events",
		"application/json", bytes.NewReader(body))
	if err != nil {
		t.Fatalf("post auth-event: %v", err)
	}
	return resp
}

func testAuthEvent(success bool, snName string) gen.AuthEvent {
	return gen.AuthEvent{
		NfInstanceId:       uuid.MustParse("6c455a20-0000-4000-8000-000000000001"),
		AuthType:           gen.AuthTypeN5GAKA,
		Success:            success,
		ServingNetworkName: snName,
		TimeStamp:          time.Date(2026, 7, 16, 12, 0, 0, 0, time.UTC),
	}
}

// TestConfirmAuth_StoresAndUpserts proves TS 29.503 §5.4.2.3.2: the
// POSTed AuthEvent (success AND failure) is persisted, readable from
// the store, keyed one-per-serving-network (a re-confirm for the same
// SN replaces the prior event), and the 201 Location addresses the
// individual created resource.
func TestConfirmAuth_StoresAndUpserts(t *testing.T) {
	fake := &fakeUDR{}
	const supi = "imsi-001010000000001"
	seedAuthSub(t, fake, supi)
	srv := newServer(t, fake)
	const sn = "5G:mnc012.mcc345.3gppnetwork.org"

	// Success event → 201 + Location of the individual resource.
	resp := postAuthEvent(t, srv.URL, supi, testAuthEvent(true, sn))
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("status=%d, want 201", resp.StatusCode)
	}
	loc := resp.Header.Get("Location")
	if loc == "" || !strings.Contains(loc, supi+"/auth-events/") {
		t.Errorf("Location=%q, want .../%s/auth-events/{authEventId}", loc, supi)
	}

	// Stored → readable, and the failure re-confirm for the same SN
	// replaces it (one AuthEvent per UE per serving network).
	resp2 := postAuthEvent(t, srv.URL, supi, testAuthEvent(false, sn))
	defer resp2.Body.Close()
	if resp2.StatusCode != http.StatusCreated {
		t.Fatalf("2nd confirm status=%d, want 201", resp2.StatusCode)
	}
	raw, ok := fake.authEvent(supi, sn)
	if !ok {
		t.Fatal("AuthEvent was not stored")
	}
	var stored gen.AuthEvent
	if err := json.Unmarshal(raw, &stored); err != nil {
		t.Fatalf("stored AuthEvent undecodable: %v", err)
	}
	if stored.Success != false || stored.ServingNetworkName != sn || stored.AuthType != gen.AuthTypeN5GAKA {
		t.Errorf("stored event = %+v, want the failure re-confirm", stored)
	}
	if len(fake.authEvents[supi]) != 1 {
		t.Errorf("events for SN = %d, want 1 (upsert per serving network)", len(fake.authEvents[supi]))
	}
}

// TestConfirmAuth_RejectsMalformed: missing mandatory IEs
// (TS 29.503 Table 6.3.6.2.7-1) or a non-JSON body are 400; nothing is
// stored.
func TestConfirmAuth_RejectsMalformed(t *testing.T) {
	const supi = "imsi-001010000000001"
	const sn = "5G:mnc012.mcc345.3gppnetwork.org"
	cases := map[string]gen.AuthEvent{
		"missing servingNetworkName": func() gen.AuthEvent { e := testAuthEvent(true, ""); return e }(),
		"missing timeStamp":          func() gen.AuthEvent { e := testAuthEvent(true, sn); e.TimeStamp = time.Time{}; return e }(),
		"missing nfInstanceId":       func() gen.AuthEvent { e := testAuthEvent(true, sn); e.NfInstanceId = uuid.UUID{}; return e }(),
		"missing authType":           func() gen.AuthEvent { e := testAuthEvent(true, sn); e.AuthType = ""; return e }(),
	}
	for name, ev := range cases {
		t.Run(name, func(t *testing.T) {
			fake := &fakeUDR{}
			seedAuthSub(t, fake, supi)
			srv := newServer(t, fake)
			resp := postAuthEvent(t, srv.URL, supi, ev)
			defer resp.Body.Close()
			if resp.StatusCode != http.StatusBadRequest {
				t.Errorf("status=%d, want 400", resp.StatusCode)
			}
			if len(fake.authEvents) != 0 {
				t.Error("malformed AuthEvent must not be stored")
			}
		})
	}

	t.Run("non-JSON body", func(t *testing.T) {
		fake := &fakeUDR{}
		seedAuthSub(t, fake, supi)
		srv := newServer(t, fake)
		resp, err := http.Post(srv.URL+"/"+supi+"/auth-events",
			"application/json", bytes.NewReader([]byte("not json")))
		if err != nil {
			t.Fatalf("post: %v", err)
		}
		defer resp.Body.Close()
		if resp.StatusCode != http.StatusBadRequest {
			t.Errorf("status=%d, want 400", resp.StatusCode)
		}
	})
}

// TestConfirmAuth_UnknownSupi: 404 USER_NOT_FOUND per TS 29.503
// Table 6.3.3.3.3.1-3.
func TestConfirmAuth_UnknownSupi(t *testing.T) {
	fake := &fakeUDR{subs: map[string]client.AuthSub{}}
	srv := newServer(t, fake)
	resp := postAuthEvent(t, srv.URL, "imsi-001010000000999",
		testAuthEvent(true, "5G:mnc012.mcc345.3gppnetwork.org"))
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusNotFound {
		t.Errorf("status=%d, want 404", resp.StatusCode)
	}
	var pd struct {
		Cause string `json:"cause"`
	}
	_ = json.NewDecoder(resp.Body).Decode(&pd)
	if pd.Cause != "USER_NOT_FOUND" {
		t.Errorf("cause=%q, want USER_NOT_FOUND", pd.Cause)
	}
}

func TestGenerateAuthData_HexDecodeFailures(t *testing.T) {
	const supi = "imsi-001010000000001"
	cases := []struct {
		name string
		mod  func(*client.AuthSub)
	}{
		{"K too short", func(s *client.AuthSub) { s.EncPermanentKey = "abcd" }},
		{"K not hex", func(s *client.AuthSub) { s.EncPermanentKey = "not-hex-not-hex-not-hex-not-hex!" }},
		{"OPc too short", func(s *client.AuthSub) { s.EncOpcKey = "abcd" }},
		{"AMF wrong length", func(s *client.AuthSub) { s.AuthenticationManagementField = "0080" + "00" }},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			fake := &fakeUDR{}
			seedAuthSub(t, fake, supi)
			sub := fake.subs[supi]
			tc.mod(&sub)
			fake.subs[supi] = sub
			srv := newServer(t, fake)
			body, _ := json.Marshal(gen.AuthenticationInfoRequest{ServingNetworkName: "5G:mnc012.mcc345.3gppnetwork.org"})
			resp, err := http.Post(srv.URL+"/"+supi+"/security-information/generate-auth-data",
				"application/json", bytes.NewReader(body))
			if err != nil {
				t.Fatalf("post: %v", err)
			}
			defer resp.Body.Close()
			if resp.StatusCode != http.StatusInternalServerError {
				t.Errorf("status=%d, want 500", resp.StatusCode)
			}
		})
	}
}

// Sanity-check: the SQN bump output is hex-decodable as 48 bits.
func TestSQNBumpIsHex(t *testing.T) {
	fake := &fakeUDR{}
	const supi = "imsi-001010000000001"
	seedAuthSub(t, fake, supi)
	srv := newServer(t, fake)
	body, _ := json.Marshal(gen.AuthenticationInfoRequest{ServingNetworkName: "5G:mnc012.mcc345.3gppnetwork.org"})
	_, _ = http.Post(srv.URL+"/"+supi+"/security-information/generate-auth-data",
		"application/json", bytes.NewReader(body))
	if len(fake.sqnPuts) != 1 {
		t.Fatalf("expected 1 SQN put")
	}
	b, err := hex.DecodeString(fake.sqnPuts[0])
	if err != nil {
		t.Fatalf("decode SQN hex: %v", err)
	}
	if len(b) != 6 {
		t.Errorf("SQN bytes len=%d, want 6", len(b))
	}
}
