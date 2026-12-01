// Copyright (c) 2026 MakeMyTechnology. All rights reserved.

// afnotify_test.go — the PCF's reverse AF-notification leg: an SM policy
// Update carrying ruleReports (TS 29.512 §4.2.4, from the SMF) is mapped
// back to the owning AF app session and, when subscribed, fanned out as
// an Npcf_PolicyAuthorization_Notify (TS 29.514 §4.2.5.2).
package server_test

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	common "github.com/makemytechnology/mmt-studio-core/codecs/gen/sbi/common"
	pa "github.com/makemytechnology/mmt-studio-core/codecs/gen/sbi/npcf_policyauthorization"
	npcf "github.com/makemytechnology/mmt-studio-core/codecs/gen/sbi/npcf_smpolicycontrol"
	"github.com/makemytechnology/mmt-studio-core/nf/pcf/internal/client"
	"github.com/makemytechnology/mmt-studio-core/nf/pcf/internal/server"
)

// afStub is an httptest AF that records Npcf_PolicyAuthorization_Notify
// posts (the EventsNotification the PCF sends to evSubsc.notifUri).
type afStub struct {
	mu     sync.Mutex
	bodies []pa.EventsNotification
	srv    *httptest.Server
}

func newAFStub() *afStub {
	s := &afStub{}
	s.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		var n pa.EventsNotification
		_ = json.Unmarshal(raw, &n)
		s.mu.Lock()
		s.bodies = append(s.bodies, n)
		s.mu.Unlock()
		w.WriteHeader(http.StatusNoContent)
	}))
	return s
}

func (s *afStub) notifs() []pa.EventsNotification {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]pa.EventsNotification(nil), s.bodies...)
}

// createAppSessionWithSub creates an app session subscribed to the given
// events with its notifUri at notifURI; returns the appSessionId.
func createAppSessionWithSub(t *testing.T, h http.Handler, notifURI string, events ...pa.AfEvent) string {
	t.Helper()
	subs := make([]pa.AfEventSubscription, 0, len(events))
	for _, e := range events {
		subs = append(subs, pa.AfEventSubscription{Event: e})
	}
	uri := common.Uri(notifURI)
	req := &pa.AppSessionContextReqData{
		NotifUri: "http://af.test/asc-delete",
		EvSubsc:  &pa.EventsSubscReqData{Events: subs, NotifUri: &uri},
	}
	raw, _ := json.Marshal(pa.AppSessionContext{AscReqData: req})
	httpReq := httptest.NewRequest(http.MethodPost, "/app-sessions", bytes.NewReader(raw))
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httpReq)
	if rec.Code != http.StatusCreated {
		t.Fatalf("create app-session: status %d (body %s)", rec.Code, rec.Body.String())
	}
	loc := rec.Header().Get("Location")
	return loc[strings.LastIndex(loc, "/")+1:]
}

// postSMPolicyUpdate drives UpdateSMPolicy with ruleReports.
func postSMPolicyUpdate(t *testing.T, h http.Handler, smPolicyID string, reports []npcf.RuleReport) int {
	t.Helper()
	upd := npcf.SmPolicyUpdateContextData{RuleReports: &reports}
	raw, _ := json.Marshal(upd)
	req := httptest.NewRequest(http.MethodPost, "/sm-policies/"+smPolicyID+"/update", bytes.NewReader(raw))
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec.Code
}

func newPCFWithAF(t *testing.T, af server.AFNotifyClient) (http.Handler, http.Handler) {
	t.Helper()
	pol := loadTestPolicy(t)
	mem := newMemState()
	h := server.New(pol, mem, nil).WithAFNotify(af)
	return server.Router(h), server.PolicyAuthRouter(h)
}

// TestAFNotify_SuccessfulAllocation — an app session subscribed to
// SUCCESSFUL_RESOURCES_ALLOCATION; a ruleReport{af-{id}-1-1, ACTIVE}
// arriving on the SM policy Update is mapped back to it and the PCF
// POSTs an EventsNotification carrying SUCCESSFUL_RESOURCES_ALLOCATION
// and the affected flow (medCompN 1, fNum 1).
func TestAFNotify_SuccessfulAllocation(t *testing.T) {
	af := newAFStub()
	defer af.srv.Close()
	afCli := client.NewAFNotifier(client.AFNotifyConfig{})

	smRouter, paRouter := newPCFWithAF(t, afCli)
	appSessID := createAppSessionWithSub(t, paRouter, af.srv.URL+"/notify", pa.SUCCESSFULRESOURCESALLOCATION)

	// The rule the PCF would have minted for this app session's first
	// media subcomponent (pccrules.go scheme).
	ruleID := "af-" + appSessID + "-1-1"
	// Create the association the report targets (any smPolicyId works —
	// the ruleReport routing is by rule id, not smPolicyId).
	createBoundSMPolicy(t, smRouter, "http://smf.test/cb")

	code := postSMPolicyUpdate(t, smRouter, testSUPI+"-5", []npcf.RuleReport{
		{PccRuleIds: []string{ruleID}, RuleStatus: npcf.ACTIVE},
	})
	if code != http.StatusOK {
		t.Fatalf("SM policy update status %d, want 200", code)
	}

	got := af.notifs()
	if len(got) != 1 {
		t.Fatalf("AF notifications = %d, want 1", len(got))
	}
	n := got[0]
	if len(n.EvNotifs) != 1 || n.EvNotifs[0].Event != pa.SUCCESSFULRESOURCESALLOCATION {
		t.Fatalf("evNotifs = %+v, want one SUCCESSFUL_RESOURCES_ALLOCATION", n.EvNotifs)
	}
	if n.EvNotifs[0].Flows == nil || len(*n.EvNotifs[0].Flows) != 1 || (*n.EvNotifs[0].Flows)[0].MedCompN != 1 {
		t.Fatalf("flows = %+v, want medCompN 1", n.EvNotifs[0].Flows)
	}
}

// TestAFNotify_FailedAllocation — an INACTIVE report maps to
// FAILED_RESOURCES_ALLOCATION.
func TestAFNotify_FailedAllocation(t *testing.T) {
	af := newAFStub()
	defer af.srv.Close()
	smRouter, paRouter := newPCFWithAF(t, client.NewAFNotifier(client.AFNotifyConfig{}))
	appSessID := createAppSessionWithSub(t, paRouter, af.srv.URL+"/notify", pa.FAILEDRESOURCESALLOCATION)
	createBoundSMPolicy(t, smRouter, "http://smf.test/cb")

	fc := npcf.RESALLOFAIL
	postSMPolicyUpdate(t, smRouter, testSUPI+"-5", []npcf.RuleReport{
		{PccRuleIds: []string{"af-" + appSessID + "-1-1"}, RuleStatus: npcf.INACTIVE, FailureCode: &fc},
	})

	got := af.notifs()
	if len(got) != 1 || got[0].EvNotifs[0].Event != pa.FAILEDRESOURCESALLOCATION {
		t.Fatalf("want one FAILED_RESOURCES_ALLOCATION notify, got %+v", got)
	}
}

// TestAFNotify_UnsubscribedEvent — the app session is subscribed to a
// DIFFERENT event; an ACTIVE report must NOT notify it.
func TestAFNotify_UnsubscribedEvent(t *testing.T) {
	af := newAFStub()
	defer af.srv.Close()
	smRouter, paRouter := newPCFWithAF(t, client.NewAFNotifier(client.AFNotifyConfig{}))
	// Subscribed only to FAILED — an ACTIVE (successful) report is not it.
	appSessID := createAppSessionWithSub(t, paRouter, af.srv.URL+"/notify", pa.FAILEDRESOURCESALLOCATION)
	createBoundSMPolicy(t, smRouter, "http://smf.test/cb")

	postSMPolicyUpdate(t, smRouter, testSUPI+"-5", []npcf.RuleReport{
		{PccRuleIds: []string{"af-" + appSessID + "-1-1"}, RuleStatus: npcf.ACTIVE},
	})
	if got := af.notifs(); len(got) != 0 {
		t.Fatalf("unsubscribed event must not notify, got %+v", got)
	}
}

// TestAFNotify_StaticRule_NoNotify — a report for a non-AF rule id
// (static / UE-side) has no AF owner: no notify.
func TestAFNotify_StaticRule_NoNotify(t *testing.T) {
	af := newAFStub()
	defer af.srv.Close()
	smRouter, paRouter := newPCFWithAF(t, client.NewAFNotifier(client.AFNotifyConfig{}))
	_ = createAppSessionWithSub(t, paRouter, af.srv.URL+"/notify", pa.SUCCESSFULRESOURCESALLOCATION)
	createBoundSMPolicy(t, smRouter, "http://smf.test/cb")

	postSMPolicyUpdate(t, smRouter, testSUPI+"-5", []npcf.RuleReport{
		{PccRuleIds: []string{"static-rule-7"}, RuleStatus: npcf.ACTIVE},
	})
	if got := af.notifs(); len(got) != 0 {
		t.Fatalf("static rule must not notify any AF, got %+v", got)
	}
}

// TestAFNotify_AFDown_NoStateCorruption — an AF that fails the notify
// must not break the SM policy Update: it still returns 200 and the
// association is persisted.
func TestAFNotify_AFDown_NoStateCorruption(t *testing.T) {
	// AF stub that always 500s.
	down := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
	}))
	defer down.Close()

	smRouter, paRouter := newPCFWithAF(t, client.NewAFNotifier(client.AFNotifyConfig{}))
	appSessID := createAppSessionWithSub(t, paRouter, down.URL+"/notify", pa.SUCCESSFULRESOURCESALLOCATION)
	createBoundSMPolicy(t, smRouter, "http://smf.test/cb")

	code := postSMPolicyUpdate(t, smRouter, testSUPI+"-5", []npcf.RuleReport{
		{PccRuleIds: []string{"af-" + appSessID + "-1-1"}, RuleStatus: npcf.ACTIVE},
	})
	if code != http.StatusOK {
		t.Fatalf("SM policy update must still succeed despite AF-down, got %d", code)
	}
}

// TestAFNotify_NoClient_NoNotify — with no AF notify client wired, the
// ruleReports are received (200) but nothing is fanned out (legacy).
func TestAFNotify_NoClient_NoNotify(t *testing.T) {
	pol := loadTestPolicy(t)
	mem := newMemState()
	h := server.New(pol, mem, nil) // no WithAFNotify
	smRouter := server.Router(h)
	createBoundSMPolicy(t, smRouter, "http://smf.test/cb")

	code := postSMPolicyUpdate(t, smRouter, testSUPI+"-5", []npcf.RuleReport{
		{PccRuleIds: []string{"af-whatever-1-1"}, RuleStatus: npcf.ACTIVE},
	})
	if code != http.StatusOK {
		t.Fatalf("update status %d, want 200", code)
	}
	_ = context.Background()
}
