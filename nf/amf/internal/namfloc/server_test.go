// Copyright (c) 2026 MakeMyTechnology. All rights reserved.

package namfloc

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/google/uuid"

	nlmfgen "github.com/makemytechnology/mmt-studio-core/codecs/gen/sbi/nlmf_location"
	"github.com/makemytechnology/mmt-studio-core/nf/amf/internal/gmm"
	"github.com/makemytechnology/mmt-studio-core/platform/state"
)

// fakeStore is an in-memory gmm.RecordGetter mirroring the UDSF
// keyspace the AMF uses (realm=amf, storage=supi-index / ue-ctx).
type fakeStore struct {
	records map[string]state.Record // key: realm + "/" + storage + "/" + recordID
}

func (f *fakeStore) GetRecord(_ context.Context, realm, storage, recordID string) (state.Record, error) {
	rec, ok := f.records[realm+"/"+storage+"/"+recordID]
	if !ok {
		return state.Record{}, state.ErrNotFound
	}
	return rec, nil
}

func (f *fakeStore) put(t *testing.T, realm, storage, recordID string, v any) {
	t.Helper()
	body, err := json.Marshal(v)
	if err != nil {
		t.Fatalf("marshal record: %v", err)
	}
	if f.records == nil {
		f.records = map[string]state.Record{}
	}
	f.records[realm+"/"+storage+"/"+recordID] = state.Record{Body: body, ContentType: "application/json"}
}

// fakeLMF captures the InputData and answers with a fixed estimate.
type fakeLMF struct {
	got  *nlmfgen.InputData
	resp *nlmfgen.LocationData
	err  error
}

func (f *fakeLMF) DetermineLocation(_ context.Context, in nlmfgen.InputData) (*nlmfgen.LocationData, error) {
	f.got = &in
	if f.err != nil {
		return nil, f.err
	}
	return f.resp, nil
}

const (
	testSUPI   = "imsi-001010000000042"
	testGnbHex = "02f839:0012d687"
	testAMFID  = "8fca1a5f-53c5-4a4e-8a4b-9d2c1a6f0001"
)

func seedUE(t *testing.T, st *fakeStore) {
	t.Helper()
	st.put(t, "amf", "supi-index", testSUPI, gmm.UEIndex{AMFUENGAPID: 7, RANUENGAPID: 3})
	st.put(t, "amf", "ue-ctx", gmm.RecordIDFor(7), gmm.UECtx{
		State:          gmm.UEStateRegistered,
		AMFUENGAPID:    7,
		RANUENGAPID:    3,
		GNBGlobalIDHex: testGnbHex,
		SUPI:           testSUPI,
	})
}

func postProvidePosInfo(t *testing.T, h *Handlers, ueCtxID string, body string) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(http.MethodPost,
		"/"+ueCtxID+"/provide-pos-info", bytes.NewReader([]byte(body)))
	rr := httptest.NewRecorder()
	Router(h).ServeHTTP(rr, req)
	return rr
}

// TestProvidePositioningInfo_RelaysAndEnriches proves the happy path
// (TS 29.518 §5.5.2.2): a known UE's request is relayed to the LMF as
// Nlmf InputData carrying the UE-context enrichment — supi, this
// AMF's amfId, and the serving gNB's Global RAN Node ID in the
// measurements.servingGnbId slot — and the LMF's estimate comes back
// as ProvidePosInfoExt.
func TestProvidePositioningInfo_RelaysAndEnriches(t *testing.T) {
	st := &fakeStore{}
	seedUE(t, st)
	age := 5
	lmf := &fakeLMF{resp: &nlmfgen.LocationData{
		LocationEstimate: nlmfgen.GeographicArea{
			Shape: nlmfgen.POINT,
			Point: &nlmfgen.Point{Lat: 48.2082, Lon: 16.3738},
		},
		AgeOfLocationEstimate: &age,
	}}
	h := New(st, lmf, uuid.MustParse(testAMFID), nil)

	rr := postProvidePosInfo(t, h, testSUPI,
		`{"lcsClientType":"EMERGENCY_SERVICES","lcsLocation":"CURRENT_LOCATION",
		  "lcsQoS":{"lcsQosClass":"BEST_EFFORT","hAccuracy":50},
		  "lcsSupportedGADShapes":"POINT",
		  "additionalSuppGADShapes":["POINT_UNCERTAINTY_CIRCLE"]}`)
	if rr.Code != http.StatusOK {
		t.Fatalf("status %d, want 200; body %s", rr.Code, rr.Body.String())
	}

	// Response relays the LMF estimate.
	var resp struct {
		LocationEstimate *struct {
			Shape string `json:"shape"`
			Point *struct {
				Lat float64 `json:"lat"`
				Lon float64 `json:"lon"`
			} `json:"point"`
		} `json:"locationEstimate"`
		Age *int `json:"ageOfLocationEstimate"`
	}
	if err := json.Unmarshal(rr.Body.Bytes(), &resp); err != nil {
		t.Fatalf("decode response: %v", err)
	}
	if resp.LocationEstimate == nil || resp.LocationEstimate.Point == nil ||
		resp.LocationEstimate.Point.Lat != 48.2082 || resp.LocationEstimate.Point.Lon != 16.3738 {
		t.Fatalf("estimate not relayed: %s", rr.Body.String())
	}
	if resp.Age == nil || *resp.Age != 5 {
		t.Fatalf("ageOfLocationEstimate not relayed: %s", rr.Body.String())
	}

	// LMF request carries the UE-context enrichment.
	if lmf.got == nil {
		t.Fatal("LMF never called")
	}
	if lmf.got.Supi == nil || string(*lmf.got.Supi) != testSUPI {
		t.Fatalf("LMF supi = %v, want %s", lmf.got.Supi, testSUPI)
	}
	if lmf.got.AmfId == nil || lmf.got.AmfId.String() != testAMFID {
		t.Fatalf("LMF amfId = %v, want %s", lmf.got.AmfId, testAMFID)
	}
	if string(lmf.got.ExternalClientType) != "EMERGENCY_SERVICES" {
		t.Fatalf("LMF externalClientType = %q", lmf.got.ExternalClientType)
	}
	if lmf.got.Measurements == nil || lmf.got.Measurements.ServingGnbId == nil ||
		*lmf.got.Measurements.ServingGnbId != testGnbHex {
		t.Fatalf("serving gNB not forwarded: %+v", lmf.got.Measurements)
	}
	if lmf.got.LocationQoS == nil || lmf.got.LocationQoS.HAccuracy == nil ||
		*lmf.got.LocationQoS.HAccuracy != 50 {
		t.Fatalf("locationQoS not forwarded: %+v", lmf.got.LocationQoS)
	}
	if lmf.got.SupportedGADShapes == nil || len(*lmf.got.SupportedGADShapes) != 2 {
		t.Fatalf("GAD shapes not merged: %+v", lmf.got.SupportedGADShapes)
	}
}

// TestProvidePositioningInfo_UnknownUE proves an unindexed SUPI is
// answered 404 CONTEXT_NOT_FOUND without touching the LMF.
func TestProvidePositioningInfo_UnknownUE(t *testing.T) {
	st := &fakeStore{}
	lmf := &fakeLMF{}
	h := New(st, lmf, uuid.New(), nil)

	rr := postProvidePosInfo(t, h, "imsi-999999999999999",
		`{"lcsClientType":"EMERGENCY_SERVICES","lcsLocation":"CURRENT_LOCATION"}`)
	if rr.Code != http.StatusNotFound {
		t.Fatalf("status %d, want 404; body %s", rr.Code, rr.Body.String())
	}
	var pd struct {
		Cause *string `json:"cause"`
	}
	_ = json.Unmarshal(rr.Body.Bytes(), &pd)
	if pd.Cause == nil || *pd.Cause != "CONTEXT_NOT_FOUND" {
		t.Fatalf("cause = %v, want CONTEXT_NOT_FOUND", pd.Cause)
	}
	if lmf.got != nil {
		t.Fatal("LMF must not be called for an unknown UE")
	}
}

// TestProvidePositioningInfo_LMFDown proves an LMF failure surfaces
// as a 500 ProblemDetails (the AMF is a pure relay — no stub).
func TestProvidePositioningInfo_LMFDown(t *testing.T) {
	st := &fakeStore{}
	seedUE(t, st)
	lmf := &fakeLMF{err: errors.New("connection refused")}
	h := New(st, lmf, uuid.New(), nil)

	rr := postProvidePosInfo(t, h, testSUPI,
		`{"lcsClientType":"EMERGENCY_SERVICES","lcsLocation":"CURRENT_LOCATION"}`)
	if rr.Code != http.StatusInternalServerError {
		t.Fatalf("status %d, want 500; body %s", rr.Code, rr.Body.String())
	}
	var pd struct {
		Cause *string `json:"cause"`
	}
	_ = json.Unmarshal(rr.Body.Bytes(), &pd)
	if pd.Cause == nil || *pd.Cause != "INTERNAL_ERROR" {
		t.Fatalf("cause = %v, want INTERNAL_ERROR", pd.Cause)
	}
}

// TestProvidePositioningInfo_MandatoryIEs proves the TS 29.518
// §6.4.6.2.2 mandatory IEs (lcsClientType, lcsLocation) are enforced.
func TestProvidePositioningInfo_MandatoryIEs(t *testing.T) {
	st := &fakeStore{}
	seedUE(t, st)
	h := New(st, &fakeLMF{}, uuid.New(), nil)

	for name, body := range map[string]string{
		"missing lcsClientType": `{"lcsLocation":"CURRENT_LOCATION"}`,
		"missing lcsLocation":   `{"lcsClientType":"EMERGENCY_SERVICES"}`,
	} {
		rr := postProvidePosInfo(t, h, testSUPI, body)
		if rr.Code != http.StatusBadRequest {
			t.Fatalf("%s: status %d, want 400", name, rr.Code)
		}
	}
}

// TestProvidePositioningInfo_NcgiFromPersistedULI proves the LMF
// request carries the TS 29.572 §6.1.6.2.2 InputData ncgi when the
// UECtx holds a persisted NGAP User Location Information (TS 38.413
// §9.3.1.16) — and that a UE without ULI keeps the legacy
// gNB-granularity request shape (no ncgi, never fabricated).
func TestProvidePositioningInfo_NcgiFromPersistedULI(t *testing.T) {
	st := &fakeStore{}
	st.put(t, "amf", "supi-index", testSUPI, gmm.UEIndex{AMFUENGAPID: 7, RANUENGAPID: 3})
	st.put(t, "amf", "ue-ctx", gmm.RecordIDFor(7), gmm.UECtx{
		State:          gmm.UEStateRegistered,
		AMFUENGAPID:    7,
		RANUENGAPID:    3,
		GNBGlobalIDHex: testGnbHex,
		SUPI:           testSUPI,
		// Persisted userLocationInformationNR: NR-CGI PLMN 001/01
		// (BCD 00 f1 10) + 36-bit NCI as 9 hex chars.
		NRCellIDHex: "0012d6870",
		NRCGIPLMN:   []byte{0x00, 0xF1, 0x10},
		TAIPLMN:     []byte{0x00, 0xF1, 0x10},
		TAC:         []byte{0x00, 0x00, 0x01},
	})
	lmf := &fakeLMF{resp: &nlmfgen.LocationData{
		LocationEstimate: nlmfgen.GeographicArea{
			Shape: nlmfgen.POINT,
			Point: &nlmfgen.Point{Lat: 1, Lon: 2},
		},
	}}
	h := New(st, lmf, uuid.MustParse(testAMFID), nil)

	rr := postProvidePosInfo(t, h, testSUPI,
		`{"lcsClientType":"EMERGENCY_SERVICES","lcsLocation":"CURRENT_LOCATION"}`)
	if rr.Code != http.StatusOK {
		t.Fatalf("status %d, want 200; body %s", rr.Code, rr.Body.String())
	}
	if lmf.got == nil || lmf.got.Ncgi == nil {
		t.Fatalf("LMF InputData carries no ncgi: %+v", lmf.got)
	}
	if lmf.got.Ncgi.NrCellId != "0012d6870" {
		t.Fatalf("ncgi.nrCellId = %q, want 0012d6870", lmf.got.Ncgi.NrCellId)
	}
	if lmf.got.Ncgi.PlmnId.Mcc != "001" || lmf.got.Ncgi.PlmnId.Mnc != "01" {
		t.Fatalf("ncgi.plmnId = %+v, want 001/01", lmf.got.Ncgi.PlmnId)
	}
	// The gNB-level enrichment still rides alongside.
	if lmf.got.Measurements == nil || lmf.got.Measurements.ServingGnbId == nil {
		t.Fatalf("servingGnbId dropped: %+v", lmf.got.Measurements)
	}

	// Legacy pin: a UE whose RAN never reported ULI sends no ncgi.
	st2 := &fakeStore{}
	seedUE(t, st2)
	lmf2 := &fakeLMF{resp: lmf.resp}
	h2 := New(st2, lmf2, uuid.MustParse(testAMFID), nil)
	rr2 := postProvidePosInfo(t, h2, testSUPI,
		`{"lcsClientType":"EMERGENCY_SERVICES","lcsLocation":"CURRENT_LOCATION"}`)
	if rr2.Code != http.StatusOK {
		t.Fatalf("legacy status %d, want 200", rr2.Code)
	}
	if lmf2.got == nil || lmf2.got.Ncgi != nil {
		t.Fatalf("legacy request must carry no ncgi, got %+v", lmf2.got.Ncgi)
	}
}
