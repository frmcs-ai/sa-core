// Copyright (c) 2026 MakeMyTechnology. All rights reserved.

package server_test

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync"
	"testing"

	common "github.com/makemytechnology/mmt-studio-core/codecs/gen/sbi/common"
	npcf "github.com/makemytechnology/mmt-studio-core/codecs/gen/sbi/npcf_smpolicycontrol"
	udrgen "github.com/makemytechnology/mmt-studio-core/codecs/gen/sbi/nudr_datarepository"
	pcfclient "github.com/makemytechnology/mmt-studio-core/nf/pcf/internal/client"
	"github.com/makemytechnology/mmt-studio-core/nf/pcf/internal/policy"
	"github.com/makemytechnology/mmt-studio-core/nf/pcf/internal/server"
	"github.com/makemytechnology/mmt-studio-core/platform/state"
)

// memState is an in-memory StateClient.
type memState struct {
	mu sync.Mutex
	m  map[string]state.Record
}

func newMemState() *memState { return &memState{m: map[string]state.Record{}} }
func key(realm, storage, id string) string {
	return realm + "/" + storage + "/" + id
}
func (s *memState) PutRecord(_ context.Context, realm, storage, id string, r state.Record) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.m[key(realm, storage, id)] = r
	return nil
}
func (s *memState) GetRecord(_ context.Context, realm, storage, id string) (state.Record, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	r, ok := s.m[key(realm, storage, id)]
	if !ok {
		return state.Record{}, state.ErrNotFound
	}
	return r, nil
}
func (s *memState) DeleteRecord(_ context.Context, realm, storage, id string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.m, key(realm, storage, id))
	return nil
}

// fakeUDR returns a canned SmPolicyData (or ErrNoPolicyData).
type fakeUDR struct {
	data *udrgen.SmPolicyData
	err  error
}

func (f *fakeUDR) GetSmPolicyData(context.Context, string) (*udrgen.SmPolicyData, error) {
	return f.data, f.err
}

func loadTestPolicy(t *testing.T) *policy.Policy {
	t.Helper()
	dir := t.TempDir()
	p := filepath.Join(dir, "policy.yaml")
	// Default: offline only (no online). The UDR override flips online on.
	body := `
default:
  sessAmbr: { uplink: "100 Mbps", downlink: "500 Mbps" }
  qos: { fiveQi: 9, arpLevel: 8 }
  offline: true
`
	if err := os.WriteFile(p, []byte(body), 0o644); err != nil {
		t.Fatalf("write policy: %v", err)
	}
	pol, err := policy.Load(p)
	if err != nil {
		t.Fatalf("policy.Load: %v", err)
	}
	return pol
}

func createSMPolicy(t *testing.T, h http.Handler) npcf.SmPolicyDecision {
	t.Helper()
	sd := "010203"
	ctxData := npcf.SmPolicyContextData{
		Supi:            "imsi-001010000000001",
		PduSessionId:    5,
		Dnn:             "internet",
		NotificationUri: "http://smf.test/cb",
		SliceInfo:       &common.Snssai{Sst: 1, Sd: &sd},
	}
	raw, _ := json.Marshal(ctxData)
	req := httptest.NewRequest(http.MethodPost, "/sm-policies", bytes.NewReader(raw))
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusCreated {
		t.Fatalf("CreateSMPolicy: status %d, want 201 (body %s)", rec.Code, rec.Body.String())
	}
	var dec npcf.SmPolicyDecision
	if err := json.Unmarshal(rec.Body.Bytes(), &dec); err != nil {
		t.Fatalf("decode decision: %v", err)
	}
	return dec
}

// TestPCF_UDROverride proves the UDR SM policy data overrides the
// configured charging method (TS 29.519 §5.4.2.15 online/offline).
func TestPCF_UDROverride(t *testing.T) {
	pol := loadTestPolicy(t)

	// Baseline: no UDR → configured policy (offline true, online unset).
	base := server.New(pol, newMemState(), nil)
	dec := createSMPolicy(t, server.Router(base))
	if dec.Online != nil && *dec.Online {
		t.Fatal("baseline online should be false/unset (configured offline-only)")
	}

	// UDR data flips online on for (sst=1, dnn=internet).
	online := true
	sd := "010203"
	data := &udrgen.SmPolicyData{
		SmPolicySnssaiData: map[string]udrgen.SmPolicySnssaiData{
			"1-010203": {
				Snssai: common.Snssai{Sst: 1, Sd: &sd},
				SmPolicyDnnData: &map[string]udrgen.SmPolicyDnnData{
					"internet": {Dnn: "internet", Online: &online},
				},
			},
		},
	}
	withUDR := server.New(pol, newMemState(), nil).WithUDR(&fakeUDR{data: data})
	dec = createSMPolicy(t, server.Router(withUDR))
	if dec.Online == nil || !*dec.Online {
		t.Fatalf("UDR override did not enable online charging: %+v", dec.Online)
	}

	// UDR "no data" → configured policy stands (no error).
	noData := server.New(pol, newMemState(), nil).WithUDR(&fakeUDR{err: pcfclient.ErrNoPolicyData})
	dec = createSMPolicy(t, server.Router(noData))
	if dec.Online != nil && *dec.Online {
		t.Fatal("online should remain unset when UDR has no policy data")
	}
}
