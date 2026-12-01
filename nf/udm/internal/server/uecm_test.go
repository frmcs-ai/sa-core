// Copyright (c) 2026 MakeMyTechnology. All rights reserved.

package server_test

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"

	"github.com/makemytechnology/mmt-studio-core/nf/udm/internal/client"
	"github.com/makemytechnology/mmt-studio-core/nf/udm/internal/server"
)

// fakeUECMStore is an in-memory server.UECMStore.
type fakeUECMStore struct {
	mu   sync.Mutex
	data map[string][]byte // AMF registrations
	smsf map[string][]byte // SMSF registrations
}

func newFakeUECMStore() *fakeUECMStore {
	return &fakeUECMStore{data: map[string][]byte{}, smsf: map[string][]byte{}}
}

func (f *fakeUECMStore) GetAmfContext(_ context.Context, supi string) ([]byte, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	raw, ok := f.data[supi]
	if !ok {
		return nil, client.ErrNotFound
	}
	return raw, nil
}

func (f *fakeUECMStore) PutAmfContext(_ context.Context, supi string, raw []byte) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	cp := make([]byte, len(raw))
	copy(cp, raw)
	f.data[supi] = cp
	return nil
}

func (f *fakeUECMStore) DeleteAmfContext(_ context.Context, supi string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	delete(f.data, supi)
	return nil
}

func (f *fakeUECMStore) GetSmsfContext(_ context.Context, supi string) ([]byte, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	raw, ok := f.smsf[supi]
	if !ok {
		return nil, client.ErrNotFound
	}
	return raw, nil
}

func (f *fakeUECMStore) PutSmsfContext(_ context.Context, supi string, raw []byte) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	cp := make([]byte, len(raw))
	copy(cp, raw)
	f.smsf[supi] = cp
	return nil
}

func (f *fakeUECMStore) DeleteSmsfContext(_ context.Context, supi string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	delete(f.smsf, supi)
	return nil
}

func newUECMServer(t *testing.T, s server.UECMStore) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(server.UECMRouter(server.NewUECM(s, nil)))
	t.Cleanup(srv.Close)
	return srv
}

func amfRegBody(amfInstanceID, deregCallbackURI string) []byte {
	return []byte(fmt.Sprintf(`{"amfInstanceId":%q,"deregCallbackUri":%q,`+
		`"guami":{"plmnId":{"mcc":"001","mnc":"01"},"amfId":"020040"},"ratType":"NR"}`,
		amfInstanceID, deregCallbackURI))
}

// TestUECM_Registration_Takeover_NotifiesOldAMF is the north-star: a
// second AMF registering for the same UE (TS 29.503 §5.3.2.2) triggers
// the UDM to push a DeregistrationNotification (§5.3.2.3) to the FIRST
// AMF's deregCallbackUri, and Get then returns the new AMF.
func TestUECM_Registration_Takeover_NotifiesOldAMF(t *testing.T) {
	const supi = "imsi-001010000000001"
	const amfA = "11111111-1111-1111-1111-111111111111"
	const amfB = "22222222-2222-2222-2222-222222222222"

	// Mock old-AMF callback endpoint records the dereg-notification.
	var notified int
	var gotReason, gotAccess string
	var mu sync.Mutex
	oldAMF := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			DeregReason string `json:"deregReason"`
			AccessType  string `json:"accessType"`
		}
		_ = json.NewDecoder(r.Body).Decode(&body)
		mu.Lock()
		notified++
		gotReason = body.DeregReason
		gotAccess = body.AccessType
		mu.Unlock()
		w.WriteHeader(http.StatusNoContent)
	}))
	defer oldAMF.Close()

	srv := newUECMServer(t, newFakeUECMStore())
	regURL := srv.URL + "/" + supi + "/registrations/amf-3gpp-access"

	// Register AMF-A with its callback pointing at the mock.
	put(t, regURL, amfRegBody(amfA, oldAMF.URL+"/dereg"), http.StatusCreated)
	mu.Lock()
	if notified != 0 {
		t.Fatalf("first registration should not notify anyone (got %d)", notified)
	}
	mu.Unlock()

	// Register AMF-B — takeover. The UDM must notify AMF-A.
	put(t, regURL, amfRegBody(amfB, "http://amf-b.invalid/dereg"), http.StatusCreated)
	mu.Lock()
	if notified != 1 {
		t.Errorf("takeover: expected 1 dereg-notification to old AMF, got %d", notified)
	}
	if gotReason != "UE_INITIAL_REGISTRATION" {
		t.Errorf("dereg reason = %q, want UE_INITIAL_REGISTRATION", gotReason)
	}
	// TS 29.503 §6.2.6.2.5: accessType "shall be present in
	// Deregistration Notifications sent to the AMF".
	if gotAccess != "3GPP_ACCESS" {
		t.Errorf("accessType = %q, want 3GPP_ACCESS", gotAccess)
	}
	mu.Unlock()

	// Get returns the current (AMF-B) registration.
	resp, err := http.Get(regURL)
	if err != nil {
		t.Fatalf("GET: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET status=%d, want 200", resp.StatusCode)
	}
	var reg struct {
		AmfInstanceId string `json:"amfInstanceId"`
	}
	_ = json.NewDecoder(resp.Body).Decode(&reg)
	if reg.AmfInstanceId != amfB {
		t.Errorf("serving AMF = %q, want %q", reg.AmfInstanceId, amfB)
	}
}

// TS 29.503 V19.6.0 §5.3.2.4.2 uses merge PATCH for AMF
// deregistration: a matching GUAMI sets purgeFlag and the registration
// resource remains available. §6.2.6.2.7 compares MCC/MNC, Region ID
// and Set ID, so another AMF Pointer in the same Set is a match.
func TestUECM_AMFDeregistrationPatch_SetsPurgeFlagAndRetainsResource(t *testing.T) {
	const supi = "imsi-001010000000002"
	const amfA = "33333333-3333-3333-3333-333333333333"
	srv := newUECMServer(t, newFakeUECMStore())
	regURL := srv.URL + "/" + supi + "/registrations/amf-3gpp-access"

	put(t, regURL, amfRegBody(amfA, "http://amf-a.invalid/dereg"), http.StatusCreated)

	// 020041 differs from the stored 020040 only in the six-bit AMF
	// Pointer; it has the same PLMN, Region ID and Set ID.
	patchAMFRegistration(t, regURL,
		[]byte(`{"guami":{"plmnId":{"mcc":"001","mnc":"01"},"amfId":"020041"},"purgeFlag":true}`),
		"application/merge-patch+json", http.StatusNoContent)

	resp, err := http.Get(regURL)
	if err != nil {
		t.Fatalf("GET after PATCH: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET after PATCH status=%d, want 200 (resource retained)", resp.StatusCode)
	}
	var got struct {
		AmfInstanceID string `json:"amfInstanceId"`
		PurgeFlag     *bool  `json:"purgeFlag"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&got); err != nil {
		t.Fatalf("decode retained registration: %v", err)
	}
	if got.AmfInstanceID != amfA || got.PurgeFlag == nil || !*got.PurgeFlag {
		t.Fatalf("retained registration = %+v, want original AMF and purgeFlag=true", got)
	}
}

func TestUECM_AMFDeregistrationPatch_RejectsMismatchedGUAMI(t *testing.T) {
	const supi = "imsi-001010000000007"
	srv := newUECMServer(t, newFakeUECMStore())
	regURL := srv.URL + "/" + supi + "/registrations/amf-3gpp-access"
	put(t, regURL, amfRegBody("88888888-8888-8888-8888-888888888888", "http://amf.invalid/dereg"), http.StatusCreated)

	// 020080 has a different AMF Set ID from the stored 020040.
	patchAMFRegistration(t, regURL,
		[]byte(`{"guami":{"plmnId":{"mcc":"001","mnc":"01"},"amfId":"020080"},"purgeFlag":true}`),
		"application/merge-patch+json", http.StatusForbidden)

	resp, err := http.Get(regURL)
	if err != nil {
		t.Fatalf("GET after rejected PATCH: %v", err)
	}
	defer resp.Body.Close()
	var got struct {
		PurgeFlag *bool `json:"purgeFlag"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&got); err != nil {
		t.Fatalf("decode registration: %v", err)
	}
	if got.PurgeFlag != nil {
		t.Fatalf("mismatched GUAMI changed purgeFlag to %v", *got.PurgeFlag)
	}
}

func TestUECM_AMFDeregistrationPatch_ValidatesWireContract(t *testing.T) {
	const missingSUPI = "imsi-001010000000008"
	srv := newUECMServer(t, newFakeUECMStore())
	missingURL := srv.URL + "/" + missingSUPI + "/registrations/amf-3gpp-access"
	bodyTrue := []byte(`{"guami":{"plmnId":{"mcc":"001","mnc":"01"},"amfId":"020040"},"purgeFlag":true}`)

	patchAMFRegistration(t, missingURL, bodyTrue, "application/merge-patch+json", http.StatusNotFound)

	const supi = "imsi-001010000000009"
	regURL := srv.URL + "/" + supi + "/registrations/amf-3gpp-access"
	put(t, regURL, amfRegBody("99999999-9999-9999-9999-999999999999", "http://amf.invalid/dereg"), http.StatusCreated)
	patchAMFRegistration(t, regURL,
		[]byte(`{"guami":{"plmnId":{"mcc":"001","mnc":"01"},"amfId":"020040"}}`),
		"application/merge-patch+json", http.StatusBadRequest)
	patchAMFRegistration(t, regURL,
		[]byte(`{"guami":{"plmnId":{"mcc":"001","mnc":"01"},"amfId":"020040"},"purgeFlag":false}`),
		"application/merge-patch+json", http.StatusBadRequest)
	patchAMFRegistration(t, regURL, bodyTrue, "application/json", http.StatusUnsupportedMediaType)

	// The local OAS no longer exposes the incorrect AMF DELETE route.
	req, _ := http.NewRequest(http.MethodDelete, regURL, nil)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("DELETE probe: %v", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusMethodNotAllowed {
		t.Fatalf("DELETE status=%d, want 405", resp.StatusCode)
	}
}

// TestUECM_SmsfRegistration_CRUDRoundTrip exercises the SMSF
// registration lifecycle (TS 29.503 §5.3.2.2.5 / §5.3.2.5.5 /
// §5.3.2.4.5): PUT creates (201), a second PUT updates (200), GET
// returns the stored representation, DELETE removes it (204,
// idempotent), GET then 404s.
func TestUECM_SmsfRegistration_CRUDRoundTrip(t *testing.T) {
	const supi = "imsi-001010000000003"
	const smsfID = "44444444-4444-4444-4444-444444444444"
	srv := newUECMServer(t, newFakeUECMStore())
	regURL := srv.URL + "/" + supi + "/registrations/smsf-3gpp-access"

	body := []byte(fmt.Sprintf(`{"smsfInstanceId":%q,"plmnId":{"mcc":"001","mnc":"01"},"smsfSbiSupInd":true}`, smsfID))
	put(t, regURL, body, http.StatusCreated) // §5.3.2.2.5 step 2a: 201 Created
	put(t, regURL, body, http.StatusOK)      // update: 200 OK

	// GET returns the stored registration (§5.3.2.5.5).
	resp, err := http.Get(regURL)
	if err != nil {
		t.Fatalf("GET: %v", err)
	}
	var reg struct {
		SmsfInstanceId string `json:"smsfInstanceId"`
		SmsfSbiSupInd  bool   `json:"smsfSbiSupInd"`
	}
	_ = json.NewDecoder(resp.Body).Decode(&reg)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET status=%d, want 200", resp.StatusCode)
	}
	if reg.SmsfInstanceId != smsfID || !reg.SmsfSbiSupInd {
		t.Errorf("GET body = %+v, want smsfInstanceId=%s smsfSbiSupInd=true", reg, smsfID)
	}

	// DELETE (§5.3.2.4.5) — 204, idempotent on repeat.
	for i := 0; i < 2; i++ {
		req, _ := http.NewRequest(http.MethodDelete, regURL, nil)
		dResp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatalf("DELETE #%d: %v", i+1, err)
		}
		_ = dResp.Body.Close()
		if dResp.StatusCode != http.StatusNoContent {
			t.Fatalf("DELETE #%d status=%d, want 204", i+1, dResp.StatusCode)
		}
	}
	gResp, err := http.Get(regURL)
	if err != nil {
		t.Fatalf("GET after delete: %v", err)
	}
	_ = gResp.Body.Close()
	if gResp.StatusCode != http.StatusNotFound {
		t.Errorf("GET after delete status=%d, want 404", gResp.StatusCode)
	}
}

// TestUECM_SmsfRegistration_MandatoryIEs — smsfInstanceId and plmnId
// are mandatory (TS 29.503 Table 6.2.6.2.6-1).
func TestUECM_SmsfRegistration_MandatoryIEs(t *testing.T) {
	srv := newUECMServer(t, newFakeUECMStore())
	regURL := srv.URL + "/imsi-001010000000004/registrations/smsf-3gpp-access"
	put(t, regURL, []byte(`{"plmnId":{"mcc":"001","mnc":"01"}}`), http.StatusBadRequest)
	put(t, regURL, []byte(`{"smsfInstanceId":"55555555-5555-5555-5555-555555555555"}`), http.StatusBadRequest)
}

// TestUECM_AdminDeregister_NotifiesAMFAndClears drives the operator
// trigger for the UDM-initiated NW deregistration (TS 29.503
// §5.3.2.3.2): POST /debug/udm/deregister pushes the
// DeregistrationNotification (default reason SUBSCRIPTION_WITHDRAWN,
// accessType 3GPP_ACCESS) to the registered AMF's deregCallbackUri
// and removes the stored registration.
func TestUECM_AdminDeregister_NotifiesAMFAndClears(t *testing.T) {
	const supi = "imsi-001010000000005"
	const amfA = "66666666-6666-6666-6666-666666666666"

	var notified int
	var gotReason, gotAccess string
	var mu sync.Mutex
	amfCb := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			DeregReason string `json:"deregReason"`
			AccessType  string `json:"accessType"`
		}
		_ = json.NewDecoder(r.Body).Decode(&body)
		mu.Lock()
		notified++
		gotReason = body.DeregReason
		gotAccess = body.AccessType
		mu.Unlock()
		w.WriteHeader(http.StatusNoContent)
	}))
	defer amfCb.Close()

	store := newFakeUECMStore()
	h := server.NewUECM(store, nil)
	sbi := httptest.NewServer(server.UECMRouter(h))
	defer sbi.Close()
	admin := httptest.NewServer(server.UECMAdminRouter(h))
	defer admin.Close()

	regURL := sbi.URL + "/" + supi + "/registrations/amf-3gpp-access"
	put(t, regURL, amfRegBody(amfA, amfCb.URL+"/dereg"), http.StatusCreated)

	// Unknown SUPI → 404.
	resp, err := http.Post(admin.URL+"/deregister", "application/json",
		bytes.NewReader([]byte(`{"supi":"imsi-999999999999999"}`)))
	if err != nil {
		t.Fatalf("admin POST (unknown): %v", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusNotFound {
		t.Fatalf("admin dereg unknown SUPI status=%d, want 404", resp.StatusCode)
	}

	// The registered UE: notification delivered, registration removed.
	resp, err = http.Post(admin.URL+"/deregister", "application/json",
		bytes.NewReader([]byte(fmt.Sprintf(`{"supi":%q}`, supi))))
	if err != nil {
		t.Fatalf("admin POST: %v", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusAccepted {
		t.Fatalf("admin dereg status=%d, want 202", resp.StatusCode)
	}
	mu.Lock()
	if notified != 1 {
		t.Errorf("dereg-notifications = %d, want 1", notified)
	}
	if gotReason != "SUBSCRIPTION_WITHDRAWN" {
		t.Errorf("dereg reason = %q, want SUBSCRIPTION_WITHDRAWN (default)", gotReason)
	}
	if gotAccess != "3GPP_ACCESS" {
		t.Errorf("accessType = %q, want 3GPP_ACCESS", gotAccess)
	}
	mu.Unlock()

	getResp, err := http.Get(regURL)
	if err != nil {
		t.Fatalf("GET after admin dereg: %v", err)
	}
	_ = getResp.Body.Close()
	if getResp.StatusCode != http.StatusNotFound {
		t.Errorf("AMF registration after admin dereg status=%d, want 404 (removed)", getResp.StatusCode)
	}
}

// TestUECM_AdminDeregister_UnreachableAMF — the synchronous operator
// trigger surfaces a dead callback as 502 and keeps the registration
// (nothing was deregistered).
func TestUECM_AdminDeregister_UnreachableAMF(t *testing.T) {
	const supi = "imsi-001010000000006"
	const amfA = "77777777-7777-7777-7777-777777777777"

	dead := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusServiceUnavailable)
	}))
	dead.Close() // connection refused

	store := newFakeUECMStore()
	h := server.NewUECM(store, nil)
	sbi := httptest.NewServer(server.UECMRouter(h))
	defer sbi.Close()
	admin := httptest.NewServer(server.UECMAdminRouter(h))
	defer admin.Close()

	regURL := sbi.URL + "/" + supi + "/registrations/amf-3gpp-access"
	put(t, regURL, amfRegBody(amfA, dead.URL+"/dereg"), http.StatusCreated)

	resp, err := http.Post(admin.URL+"/deregister", "application/json",
		bytes.NewReader([]byte(fmt.Sprintf(`{"supi":%q}`, supi))))
	if err != nil {
		t.Fatalf("admin POST: %v", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusBadGateway {
		t.Fatalf("admin dereg (dead AMF) status=%d, want 502", resp.StatusCode)
	}
	getResp, err := http.Get(regURL)
	if err != nil {
		t.Fatalf("GET: %v", err)
	}
	_ = getResp.Body.Close()
	if getResp.StatusCode != http.StatusOK {
		t.Errorf("registration after failed notify status=%d, want 200 (kept)", getResp.StatusCode)
	}
}

func put(t *testing.T, url string, body []byte, wantStatus int) {
	t.Helper()
	req, _ := http.NewRequest(http.MethodPut, url, bytes.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("PUT %s: %v", url, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != wantStatus {
		t.Fatalf("PUT %s status=%d, want %d", url, resp.StatusCode, wantStatus)
	}
}

func patchAMFRegistration(t *testing.T, url string, body []byte, contentType string, wantStatus int) {
	t.Helper()
	req, _ := http.NewRequest(http.MethodPatch, url, bytes.NewReader(body))
	req.Header.Set("Content-Type", contentType)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("PATCH %s: %v", url, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != wantStatus {
		t.Fatalf("PATCH %s status=%d, want %d", url, resp.StatusCode, wantStatus)
	}
}
