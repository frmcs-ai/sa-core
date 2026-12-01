// Copyright (c) 2026 MakeMyTechnology. All rights reserved.

package server_test

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"reflect"
	"regexp"
	"strings"
	"sync"
	"testing"

	pa "github.com/makemytechnology/mmt-studio-core/codecs/gen/sbi/npcf_policyauthorization"
	"github.com/makemytechnology/mmt-studio-core/nf/af/internal/server"
	"github.com/makemytechnology/mmt-studio-core/platform/state"
)

// fakePCF captures the AppSessionContext the AF hands to the PCF
// client. The production client (internal/client.PCF) marshals that
// struct verbatim as the POST body, so pinning its JSON pins the wire
// shape the PCF's rule derivation sees.
type fakePCF struct {
	mu      sync.Mutex
	created []pa.AppSessionContext
	updated []pa.AppSessionContextUpdateData
}

func (f *fakePCF) CreateAppSession(_ context.Context, asc pa.AppSessionContext) (string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.created = append(f.created, asc)
	return "pcf-sess-1", nil
}

func (f *fakePCF) UpdateAppSession(_ context.Context, _ string, upd pa.AppSessionContextUpdateData) (*pa.AppSessionContext, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.updated = append(f.updated, upd)
	return &pa.AppSessionContext{}, nil
}

func (f *fakePCF) DeleteAppSession(context.Context, string) error { return nil }

// fakeState is an in-memory platform/state.Client stand-in.
type fakeState struct {
	mu   sync.Mutex
	recs map[string]state.Record
}

func newFakeState() *fakeState { return &fakeState{recs: map[string]state.Record{}} }

func (f *fakeState) key(realm, storage, id string) string { return realm + "/" + storage + "/" + id }

func (f *fakeState) PutRecord(_ context.Context, realm, storage, id string, r state.Record) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.recs[f.key(realm, storage, id)] = r
	return nil
}

func (f *fakeState) GetRecord(_ context.Context, realm, storage, id string) (state.Record, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	r, ok := f.recs[f.key(realm, storage, id)]
	if !ok {
		return state.Record{}, state.ErrNotFound
	}
	return r, nil
}

func (f *fakeState) DeleteRecord(_ context.Context, realm, storage, id string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	delete(f.recs, f.key(realm, storage, id))
	return nil
}

func newAF(t *testing.T) (*fakePCF, *httptest.Server) {
	t.Helper()
	pcf := &fakePCF{}
	h := server.New(pcf, newFakeState(), nil)
	srv := httptest.NewServer(server.Router(h))
	t.Cleanup(srv.Close)
	return pcf, srv
}

// smfFlowDescGrammar mirrors the grammar of the SMF's IPFilterRule
// parser (nf/smf/internal/server/qosflow.go parseFlowDesc — the
// consumer of the fDescs the AF emits, via the PCF's PCC rule
// derivation): "permit out|in <proto|ip> from <addr[/len]>
// [port[-port]] to <addr[/len]> [port[-port]]".
var smfFlowDescGrammar = regexp.MustCompile(
	`^permit (out|in) (ip|\d{1,3}) from \S+( \d{1,5}(-\d{1,5})?)? to \S+( \d{1,5}(-\d{1,5})?)?$`)

// TestCreateSession_MediaSubComponents pins the AppSessionContext
// wire shape (TS 29.514 §5.6.2.8 MediaSubComponent) the AF builds from
// a northbound request with per-media flows: fNum sequential from 1,
// one fDescs IPFilterRule per flow, per-flow bandwidth.
func TestCreateSession_MediaSubComponents(t *testing.T) {
	pcf, srv := newAF(t)

	body := []byte(`{
		"notifUri": "http://af.test/cb",
		"afAppId": "voip-app",
		"supi": "imsi-001010000000001",
		"dnn": "internet",
		"mediaType": "AUDIO",
		"marBwUl": "10 Mbps",
		"marBwDl": "10 Mbps",
		"flows": [
			{"proto": 17, "src": "198.51.100.10", "srcPort": "5004",
			 "dst": "10.60.0.1", "dstPort": "20000-20001",
			 "marBwUl": "64 Kbps", "marBwDl": "64 Kbps"},
			{"proto": 6, "dst": "10.60.0.1"}
		]
	}`)
	resp, err := http.Post(srv.URL+"/sessions", "application/json", bytes.NewReader(body))
	if err != nil {
		t.Fatalf("POST sessions: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("status=%d, want 201", resp.StatusCode)
	}
	if len(pcf.created) != 1 {
		t.Fatalf("PCF CreateAppSession calls = %d, want 1", len(pcf.created))
	}

	raw, err := json.Marshal(pcf.created[0])
	if err != nil {
		t.Fatalf("marshal captured ASC: %v", err)
	}
	var got map[string]any
	if err := json.Unmarshal(raw, &got); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}

	// JSON pin of the medSubComps shape the PCF's mediaComponentRules
	// (nf/pcf/internal/server/pccrules.go) consumes.
	wantSubs := map[string]any{
		"1": map[string]any{
			"fNum":    float64(1),
			"fStatus": "ENABLED",
			"fDescs":  []any{"permit out 17 from 198.51.100.10 5004 to 10.60.0.1 20000-20001"},
			"marBwUl": "64 Kbps",
			"marBwDl": "64 Kbps",
		},
		"2": map[string]any{
			"fNum":    float64(2),
			"fStatus": "ENABLED",
			"fDescs":  []any{"permit out 6 from any to 10.60.0.1"},
		},
	}
	mc, ok := dig(got, "ascReqData", "medComponents", "0").(map[string]any)
	if !ok {
		t.Fatalf("medComponents[\"0\"] missing in %s", raw)
	}
	if mc["medType"] != "AUDIO" || mc["marBwUl"] != "10 Mbps" || mc["medCompN"] != float64(1) {
		t.Errorf("media component header wrong: %v", mc)
	}
	if !reflect.DeepEqual(mc["medSubComps"], wantSubs) {
		t.Errorf("medSubComps mismatch:\n got: %#v\nwant: %#v", mc["medSubComps"], wantSubs)
	}

	// Every emitted fDescs string must match the SMF parser's grammar.
	for k, s := range wantSubs {
		desc := s.(map[string]any)["fDescs"].([]any)[0].(string)
		if !smfFlowDescGrammar.MatchString(desc) {
			t.Errorf("fDescs[%s] %q does not match the SMF IPFilterRule grammar", k, desc)
		}
	}
}

// TestCreateSession_NoFlows_LegacyShape proves the legacy
// bandwidth-only wire shape is untouched when the new "flows" input is
// absent: no medSubComps key at all.
func TestCreateSession_NoFlows_LegacyShape(t *testing.T) {
	pcf, srv := newAF(t)
	body := []byte(`{"notifUri":"http://af.test/cb","mediaType":"AUDIO","marBwUl":"10 Mbps","marBwDl":"10 Mbps"}`)
	resp, err := http.Post(srv.URL+"/sessions", "application/json", bytes.NewReader(body))
	if err != nil {
		t.Fatalf("POST sessions: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("status=%d, want 201", resp.StatusCode)
	}
	raw, _ := json.Marshal(pcf.created[0])
	want := `{"ascReqData":{"medComponents":{"0":{"fStatus":"ENABLED","marBwDl":"10 Mbps","marBwUl":"10 Mbps","medCompN":1,"medType":"AUDIO"}},"notifUri":"http://af.test/cb"}}`
	if string(raw) != want {
		t.Errorf("legacy ASC changed:\n got: %s\nwant: %s", raw, want)
	}
}

// TestUpdateSession_Flows proves the PATCH body carries the same
// medSubComps shape and that the stored lineage folds the new flows.
func TestUpdateSession_Flows(t *testing.T) {
	pcf, srv := newAF(t)
	create := []byte(`{"notifUri":"http://af.test/cb","mediaType":"AUDIO","marBwUl":"10 Mbps"}`)
	resp, err := http.Post(srv.URL+"/sessions", "application/json", bytes.NewReader(create))
	if err != nil {
		t.Fatalf("POST sessions: %v", err)
	}
	var sess struct {
		PCFAppSessID string `json:"pcfAppSessionId"`
	}
	loc := resp.Header.Get("Location")
	_ = json.NewDecoder(resp.Body).Decode(&sess)
	resp.Body.Close()
	id := loc[len(loc)-36:] // uuid suffix

	upd := []byte(`{"flows":[{"proto":17,"dst":"10.60.0.1","dstPort":"4000"}]}`)
	uResp, err := http.Post(srv.URL+"/sessions/"+id+"/update", "application/json", bytes.NewReader(upd))
	if err != nil {
		t.Fatalf("POST update: %v", err)
	}
	defer uResp.Body.Close()
	if uResp.StatusCode != http.StatusOK {
		t.Fatalf("update status=%d, want 200", uResp.StatusCode)
	}
	if len(pcf.updated) != 1 {
		t.Fatalf("PCF UpdateAppSession calls = %d, want 1", len(pcf.updated))
	}
	raw, _ := json.Marshal(pcf.updated[0])
	var got map[string]any
	_ = json.Unmarshal(raw, &got)
	descs, ok := dig(got, "medComponents", "0", "medSubComps", "1", "fDescs").([]any)
	if !ok || len(descs) != 1 || descs[0] != "permit out 17 from any to 10.60.0.1 4000" {
		t.Errorf("update medSubComps wrong: %s", raw)
	}
}

// TestCreateSession_RejectsBadFlow: a malformed 5-tuple is a 400
// before anything reaches the PCF.
func TestCreateSession_RejectsBadFlow(t *testing.T) {
	pcf, srv := newAF(t)
	for name, body := range map[string]string{
		"bad proto": `{"notifUri":"http://af.test/cb","flows":[{"proto":300}]}`,
		"bad port":  `{"notifUri":"http://af.test/cb","flows":[{"dstPort":"http"}]}`,
		"bad range": `{"notifUri":"http://af.test/cb","flows":[{"dstPort":"1-99999"}]}`,
		"bad addr":  `{"notifUri":"http://af.test/cb","flows":[{"dst":"10.0.0.1 evil"}]}`,
	} {
		t.Run(name, func(t *testing.T) {
			resp, err := http.Post(srv.URL+"/sessions", "application/json", bytes.NewReader([]byte(body)))
			if err != nil {
				t.Fatalf("POST sessions: %v", err)
			}
			defer resp.Body.Close()
			if resp.StatusCode != http.StatusBadRequest {
				t.Errorf("status=%d, want 400", resp.StatusCode)
			}
		})
	}
	if len(pcf.created) != 0 {
		t.Errorf("bad flows must not reach the PCF, got %d creates", len(pcf.created))
	}
}

// dig walks nested map[string]any keys.
func dig(m map[string]any, keys ...string) any {
	var cur any = m
	for _, k := range keys {
		mm, ok := cur.(map[string]any)
		if !ok {
			return nil
		}
		cur = mm[k]
	}
	return cur
}

// TestCreateSession_RoutingOnMediaComponent pins the afRoutReq
// placement (TS 29.514 §4.2.2.8): with Flows present the routing
// requirement rides the MediaComponent (SDF-associated, precedence
// over the app level), and the RouteToLocation carries the DNAI +
// routeProfId verbatim.
func TestCreateSession_RoutingOnMediaComponent(t *testing.T) {
	pcf, srv := newAF(t)

	body := []byte(`{
		"notifUri": "http://af.test/cb",
		"afAppId": "edge-app",
		"supi": "imsi-001010000000001",
		"dnn": "internet",
		"flows": [{"src": "10.60.7.0/24"}],
		"routing": {"dnai": "edge-1", "routeProfId": "edge-profile-1"}
	}`)
	resp, err := http.Post(srv.URL+"/sessions", "application/json", bytes.NewReader(body))
	if err != nil {
		t.Fatalf("POST /sessions: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("status = %d, want 201", resp.StatusCode)
	}

	pcf.mu.Lock()
	asc := pcf.created[0]
	pcf.mu.Unlock()
	req := asc.AscReqData
	if req.AfRoutReq != nil {
		t.Fatalf("SDF-associated routing must NOT sit at the AppSessionContextReqData level: %+v", req.AfRoutReq)
	}
	mc := (*req.MedComponents)["0"]
	if mc.AfRoutReq == nil || mc.AfRoutReq.RouteToLocs == nil || len(*mc.AfRoutReq.RouteToLocs) != 1 {
		t.Fatalf("MediaComponent afRoutReq = %+v, want one RouteToLocation", mc.AfRoutReq)
	}
	loc := (*mc.AfRoutReq.RouteToLocs)[0]
	if string(loc.Dnai) != "edge-1" || loc.RouteProfId == nil || *loc.RouteProfId != "edge-profile-1" {
		t.Fatalf("RouteToLocation = %+v, want dnai=edge-1 routeProfId=edge-profile-1", loc)
	}
	if loc.RouteInfo != nil {
		t.Fatalf("no explicit N6 route requested; routeInfo must be absent: %+v", loc.RouteInfo)
	}
	// Routing-only: no media-QoS knobs on the component.
	if mc.MedType != nil || mc.MarBwUl != nil || mc.MarBwDl != nil {
		t.Fatalf("routing-only request must not fabricate media QoS: %+v", mc)
	}
}

// TestCreateSession_RoutingAppLevel pins the flow-less placement: the
// afRoutReq sits at the AppSessionContextReqData level, and explicit
// N6 routing information renders as RouteInformation (TS 29.571
// §5.4.4.16: portNumber mandatory).
func TestCreateSession_RoutingAppLevel(t *testing.T) {
	pcf, srv := newAF(t)

	body := []byte(`{
		"notifUri": "http://af.test/cb",
		"supi": "imsi-001010000000001",
		"dnn": "internet",
		"routing": {"dnai": "edge-2", "routeIpv4": "192.0.2.10", "routePort": 2152}
	}`)
	resp, err := http.Post(srv.URL+"/sessions", "application/json", bytes.NewReader(body))
	if err != nil {
		t.Fatalf("POST /sessions: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("status = %d, want 201", resp.StatusCode)
	}
	pcf.mu.Lock()
	req := pcf.created[0].AscReqData
	pcf.mu.Unlock()
	if req.MedComponents != nil {
		t.Fatalf("flow-less routing request must carry no media components: %+v", req.MedComponents)
	}
	if req.AfRoutReq == nil || req.AfRoutReq.RouteToLocs == nil {
		t.Fatal("app-level afRoutReq missing")
	}
	loc := (*req.AfRoutReq.RouteToLocs)[0]
	if string(loc.Dnai) != "edge-2" || loc.RouteInfo == nil ||
		loc.RouteInfo.Ipv4Addr == nil || string(*loc.RouteInfo.Ipv4Addr) != "192.0.2.10" ||
		int(loc.RouteInfo.PortNumber) != 2152 {
		t.Fatalf("RouteToLocation = %+v, want dnai=edge-2 + routeInfo 192.0.2.10:2152", loc)
	}
}

// TestCreateSession_RejectsBadRouting — a RoutingSpec violating the
// TS 29.571 presence rules (no routeProfId AND no routeInfo; or
// routeIpv4 without a valid port) is a 400 before anything reaches
// the PCF.
func TestCreateSession_RejectsBadRouting(t *testing.T) {
	for _, body := range []string{
		`{"notifUri":"http://af.test/cb","routing":{"dnai":"edge-1"}}`,
		`{"notifUri":"http://af.test/cb","routing":{"routeProfId":"p"}}`,
		`{"notifUri":"http://af.test/cb","routing":{"dnai":"edge-1","routeIpv4":"192.0.2.10"}}`,
	} {
		pcf, srv := newAF(t)
		resp, err := http.Post(srv.URL+"/sessions", "application/json", bytes.NewReader([]byte(body)))
		if err != nil {
			t.Fatalf("POST /sessions: %v", err)
		}
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusBadRequest {
			t.Fatalf("body %s: status = %d, want 400", body, resp.StatusCode)
		}
		pcf.mu.Lock()
		n := len(pcf.created)
		pcf.mu.Unlock()
		if n != 0 {
			t.Fatalf("body %s: invalid routing must not reach the PCF", body)
		}
	}
}

// --- reverse event-notification loop (TS 29.514 §4.2.5.2) --------------------

// newAFMounted builds an AF whose Router is mounted under the real
// "/naf-session/v1" prefix (matching app.go) — required so the
// self-served callback URI the AF advertises (built from apiRoot +
// "/naf-session/v1/...") resolves back to the same server.
func newAFMounted(t *testing.T) (*fakePCF, *httptest.Server) {
	t.Helper()
	pcf := &fakePCF{}
	h := server.New(pcf, newFakeState(), nil)
	mux := http.NewServeMux()
	mux.Handle("/naf-session/v1/", http.StripPrefix("/naf-session/v1", server.Router(h)))
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return pcf, srv
}

// createForSub POSTs a session subscribing to the given events and
// returns the afSessionId and the advertised self-served callback URI
// (evSubsc.notifUri) captured by the fake PCF.
func createForSub(t *testing.T, srv *httptest.Server, pcf *fakePCF, events ...string) (string, string) {
	t.Helper()
	body, _ := json.Marshal(map[string]any{
		"notifUri":        "http://caller.test/cb",
		"supi":            "imsi-001010000000001",
		"dnn":             "internet",
		"mediaType":       "AUDIO",
		"marBwUl":         "10 Mbps",
		"subscribeEvents": events,
	})
	resp, err := http.Post(srv.URL+"/naf-session/v1/sessions", "application/json", bytes.NewReader(body))
	if err != nil {
		t.Fatalf("POST /sessions: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("create status = %d, want 201", resp.StatusCode)
	}
	loc := resp.Header.Get("Location")
	afSessionID := loc[strings.LastIndex(loc, "/")+1:]

	pcf.mu.Lock()
	defer pcf.mu.Unlock()
	if len(pcf.created) != 1 {
		t.Fatalf("PCF creates = %d, want 1", len(pcf.created))
	}
	req := pcf.created[0].AscReqData
	if req == nil || req.EvSubsc == nil || req.EvSubsc.NotifUri == nil {
		t.Fatalf("evSubsc / notifUri not advertised to the PCF: %+v", req)
	}
	return afSessionID, string(*req.EvSubsc.NotifUri)
}

// TestSubscribe_AdvertisesSelfServedCallback — a request with
// subscribeEvents makes the AF advertise an evSubsc subscription whose
// notifUri is a "/notify" path on the AF itself for THIS session (the
// self-served design), and that URI actually serves 204.
func TestSubscribe_AdvertisesSelfServedCallback(t *testing.T) {
	pcf, srv := newAFMounted(t)
	afSessionID, notifUri := createForSub(t, srv, pcf, "SUCCESSFUL_RESOURCES_ALLOCATION")

	wantSuffix := "/naf-session/v1/sessions/" + afSessionID + "/notify"
	if !strings.HasSuffix(notifUri, wantSuffix) {
		t.Fatalf("advertised notifUri = %q, want a self-served path ending %q", notifUri, wantSuffix)
	}
	// The advertised URI must be one the AF actually serves.
	resp, err := http.Post(notifUri, "application/json",
		bytes.NewReader([]byte(`{"evNotifs":[{"event":"SUCCESSFUL_RESOURCES_ALLOCATION"}]}`)))
	if err != nil {
		t.Fatalf("POST advertised notifUri: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusNoContent {
		t.Fatalf("notify status = %d, want 204", resp.StatusCode)
	}
	// The ASC-level notifUri stays the caller's (deletion-request URI).
	if got := string(pcf.created[0].AscReqData.NotifUri); got != "http://caller.test/cb" {
		t.Fatalf("ascReqData.notifUri = %q, want the caller's URI (unchanged)", got)
	}
}

// TestNoSubscribe_LegacyShape — without subscribeEvents the AF advertises
// no evSubsc (byte-identical legacy wire shape).
func TestNoSubscribe_LegacyShape(t *testing.T) {
	pcf, srv := newAF(t)
	body := `{"notifUri":"http://caller.test/cb","supi":"imsi-1","dnn":"internet","mediaType":"AUDIO","marBwUl":"10 Mbps"}`
	resp, err := http.Post(srv.URL+"/sessions", "application/json", bytes.NewReader([]byte(body)))
	if err != nil {
		t.Fatalf("POST /sessions: %v", err)
	}
	_ = resp.Body.Close()
	pcf.mu.Lock()
	defer pcf.mu.Unlock()
	if req := pcf.created[0].AscReqData; req.EvSubsc != nil {
		t.Fatalf("no subscribeEvents must advertise no evSubsc, got %+v", req.EvSubsc)
	}
}

// TestNotify_SurfacesQoSReadiness — the PCF POSTs an EventsNotification
// to the AF's callback; the AF records it (204) and GET the session
// surfaces the per-flow QoS-readiness for the northbound caller.
func TestNotify_SurfacesQoSReadiness(t *testing.T) {
	pcf, srv := newAFMounted(t)
	afSessionID, notifUri := createForSub(t, srv, pcf, "SUCCESSFUL_RESOURCES_ALLOCATION")

	// PCF → AF: the QoS flow was admitted (medCompN 1, fNum 1).
	notif := `{"evNotifs":[{"event":"SUCCESSFUL_RESOURCES_ALLOCATION","flows":[{"medCompN":1,"fNums":[1]}]}]}`
	resp, err := http.Post(notifUri, "application/json", bytes.NewReader([]byte(notif)))
	if err != nil {
		t.Fatalf("POST notify: %v", err)
	}
	if resp.StatusCode != http.StatusNoContent {
		t.Fatalf("notify status = %d, want 204", resp.StatusCode)
	}
	_ = resp.Body.Close()

	// Northbound read-back: the session now shows the readiness outcome.
	getResp, err := http.Get(srv.URL + "/naf-session/v1/sessions/" + afSessionID)
	if err != nil {
		t.Fatalf("GET session: %v", err)
	}
	defer getResp.Body.Close()
	if getResp.StatusCode != http.StatusOK {
		t.Fatalf("GET status = %d, want 200", getResp.StatusCode)
	}
	var sess map[string]any
	if err := json.NewDecoder(getResp.Body).Decode(&sess); err != nil {
		t.Fatalf("decode session: %v", err)
	}
	le, ok := sess["lastEvent"].(map[string]any)
	if !ok {
		t.Fatalf("lastEvent missing in %v", sess)
	}
	if le["event"] != "SUCCESSFUL_RESOURCES_ALLOCATION" {
		t.Fatalf("lastEvent.event = %v, want SUCCESSFUL_RESOURCES_ALLOCATION", le["event"])
	}
	flows, ok := le["flows"].([]any)
	if !ok || len(flows) != 1 || flows[0].(map[string]any)["medCompN"] != float64(1) {
		t.Fatalf("lastEvent.flows = %v, want one medCompN 1", le["flows"])
	}
}

// TestNotify_UnknownSession_Acks — a notify for a gone session acks 204
// (idempotent) rather than 404 (which would make the PCF retry forever).
func TestNotify_UnknownSession_Acks(t *testing.T) {
	_, srv := newAFMounted(t)
	resp, err := http.Post(srv.URL+"/naf-session/v1/sessions/nonexistent/notify",
		"application/json", bytes.NewReader([]byte(`{"evNotifs":[{"event":"SUCCESSFUL_RESOURCES_ALLOCATION"}]}`)))
	if err != nil {
		t.Fatalf("POST notify: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusNoContent {
		t.Fatalf("notify status = %d, want 204", resp.StatusCode)
	}
}
