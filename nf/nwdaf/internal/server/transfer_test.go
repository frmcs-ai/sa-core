// Copyright (c) 2026 MakeMyTechnology. All rights reserved.

package server_test

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/makemytechnology/mmt-studio-core/nf/nwdaf/internal/server"
	"github.com/makemytechnology/mmt-studio-core/platform/telemetry"
)

const consumerID = "6ba7b810-9dad-11d1-80b4-00c04fd430c8"

// transferBody builds an AnalyticsSubscriptionsTransfer with one
// SubscriptionTransferInfo (TS 29.520 §5.1.6.2.40/41).
func transferBody(reqType, notifURI, prevSubID string) string {
	prev := ""
	if prevSubID != "" {
		prev = `,"prevSub":{"subscriptionId":"` + prevSubID + `"}`
	}
	return `{"subsTransInfos":[{"transReqType":"` + reqType + `",` +
		`"consumerId":"` + consumerID + `",` +
		`"nwdafEvSub":{"eventSubscriptions":[{"event":"NF_LOAD"}],"notificationURI":"` + notifURI + `"` + prev + `}}]}`
}

func postTransfer(t *testing.T, srv *httptest.Server, body string) *http.Response {
	t.Helper()
	resp, err := http.Post(srv.URL+"/nnwdaf-eventssubscription/v1/transfers",
		"application/json", bytes.NewReader([]byte(body)))
	if err != nil {
		t.Fatalf("POST transfers: %v", err)
	}
	return resp
}

func doTransfer(t *testing.T, method, url, body string) *http.Response {
	t.Helper()
	var rd *bytes.Reader
	if body != "" {
		rd = bytes.NewReader([]byte(body))
	} else {
		rd = bytes.NewReader(nil)
	}
	req, _ := http.NewRequest(method, url, rd)
	req.Header.Set("Content-Type", "application/json")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("%s %s: %v", method, url, err)
	}
	return resp
}

// TestTransfer_Prepare_CRUD covers the PREPARE lifecycle (TS 29.520
// §4.2.2.5.2/.3/.4): POST → 201 + Location + body echo; PUT → 204;
// DELETE → 204; second DELETE → 404.
func TestTransfer_Prepare_CRUD(t *testing.T) {
	h := server.New(newMemState(), nil)
	srv := httptest.NewServer(server.Router(h))
	defer srv.Close()

	resp := postTransfer(t, srv, transferBody("PREPARE", "http://consumer/notif", "old-sub-1"))
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("POST PREPARE: status %d, want 201", resp.StatusCode)
	}
	loc := resp.Header.Get("Location")
	if !strings.Contains(loc, "/nnwdaf-eventssubscription/v1/transfers/") {
		t.Fatalf("Location = %q, want a /transfers/{transferId} URI", loc)
	}
	var echoed map[string]any
	_ = json.NewDecoder(resp.Body).Decode(&echoed)
	_ = resp.Body.Close()
	if _, ok := echoed["subsTransInfos"].([]any); !ok {
		t.Fatalf("201 body = %v, want the AnalyticsSubscriptionsTransfer echo", echoed)
	}

	// PUT (still PREPARE) updates the stored request → 204.
	putResp := doTransfer(t, http.MethodPut, srv.URL+loc[strings.Index(loc, "/nnwdaf"):],
		transferBody("PREPARE", "http://consumer/notif-2", "old-sub-1"))
	_ = putResp.Body.Close()
	if putResp.StatusCode != http.StatusNoContent {
		t.Fatalf("PUT PREPARE: status %d, want 204", putResp.StatusCode)
	}

	// DELETE cancels → 204; again → 404.
	delURL := srv.URL + loc[strings.Index(loc, "/nnwdaf"):]
	delResp := doTransfer(t, http.MethodDelete, delURL, "")
	_ = delResp.Body.Close()
	if delResp.StatusCode != http.StatusNoContent {
		t.Fatalf("DELETE: status %d, want 204", delResp.StatusCode)
	}
	delResp2 := doTransfer(t, http.MethodDelete, delURL, "")
	_ = delResp2.Body.Close()
	if delResp2.StatusCode != http.StatusNotFound {
		t.Fatalf("DELETE (2nd): status %d, want 404", delResp2.StatusCode)
	}
}

// TestTransfer_Execute_AdoptsSubscription: POST with transReqType
// TRANSFER answers 204, this NWDAF adopts the subscription (a later
// fresh computation notifies the consumer through the normal fan-out),
// and the consumer is informed of the takeover with the transfer-form
// notification (oldSubscriptionId + resourceUri, §5.1.6.2.4).
func TestTransfer_Execute_AdoptsSubscription(t *testing.T) {
	hits := make(chan notifHit, 4)
	consumer := subscriberServer(t, "consumer", hits, http.StatusNoContent)
	defer consumer.Close()

	coll := &fakeCollector{samples: map[string][]telemetry.LoadSample{
		"SMF": {{LoadLevel: 30}, {LoadLevel: 50}},
	}}
	h := server.New(newMemState(), nil).WithCollector(coll)
	srv := httptest.NewServer(server.Router(h))
	defer srv.Close()

	resp := postTransfer(t, srv, transferBody("TRANSFER", consumer.URL+"/notif", "old-sub-42"))
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusNoContent {
		t.Fatalf("POST TRANSFER: status %d, want 204", resp.StatusCode)
	}

	// 1) The transfer-form notification announces the new subscription.
	hit := waitHit(t, hits)
	if hit.body["oldSubscriptionId"] != "old-sub-42" {
		t.Errorf("oldSubscriptionId = %v, want old-sub-42", hit.body["oldSubscriptionId"])
	}
	uri, _ := hit.body["resourceUri"].(string)
	newID, _ := hit.body["subscriptionId"].(string)
	if uri == "" || !strings.HasSuffix(uri, "/subscriptions/"+newID) {
		t.Fatalf("resourceUri = %q / subscriptionId = %q — id must be the URI's last segment (§5.1.6.2.4 NOTE 2)", uri, newID)
	}
	if _, has := hit.body["eventNotifications"]; has {
		t.Errorf("transfer-form notification must not carry eventNotifications (§5.1.6.2.4 NOTE 1): %v", hit.body)
	}

	// 2) The adopted subscription is live: a fresh computation fans out.
	getAnalytics(t, srv, "event-id=NF_LOAD&nf-type=SMF")
	hit = waitHit(t, hits)
	if hit.body["subscriptionId"] != newID {
		t.Errorf("fan-out subscriptionId = %v, want the adopted %s", hit.body["subscriptionId"], newID)
	}

	// 3) And it is a real resource: Unsubscribe answers 204.
	delResp := doTransfer(t, http.MethodDelete,
		srv.URL+"/nnwdaf-eventssubscription/v1/subscriptions/"+newID, "")
	_ = delResp.Body.Close()
	if delResp.StatusCode != http.StatusNoContent {
		t.Errorf("DELETE adopted subscription: status %d, want 204", delResp.StatusCode)
	}
}

// TestTransfer_Execute_WithoutPrevSub: without prevSub the transfer
// still executes (204, subscription adopted) but no transfer-form
// notification is sent — the old subscription id is unknown (honest
// narrowing).
func TestTransfer_Execute_WithoutPrevSub(t *testing.T) {
	hits := make(chan notifHit, 4)
	consumer := subscriberServer(t, "consumer", hits, http.StatusNoContent)
	defer consumer.Close()

	h := server.New(newMemState(), nil)
	srv := httptest.NewServer(server.Router(h))
	defer srv.Close()

	resp := postTransfer(t, srv, transferBody("TRANSFER", consumer.URL+"/notif", ""))
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusNoContent {
		t.Fatalf("POST TRANSFER: status %d, want 204", resp.StatusCode)
	}
	select {
	case hit := <-hits:
		t.Fatalf("unexpected notification without prevSub: %v", hit.body)
	case <-time.After(300 * time.Millisecond):
	}
}

// TestTransfer_ExecuteViaPut_RemovesResource: PUT with TRANSFER on a
// prepared resource executes and removes it (§4.2.2.5.3) — a follow-up
// DELETE finds nothing.
func TestTransfer_ExecuteViaPut_RemovesResource(t *testing.T) {
	hits := make(chan notifHit, 4)
	consumer := subscriberServer(t, "consumer", hits, http.StatusNoContent)
	defer consumer.Close()

	sched := &fakeScheduler{}
	h := server.New(newMemState(), nil).WithScheduler(sched)
	srv := httptest.NewServer(server.Router(h))
	defer srv.Close()

	resp := postTransfer(t, srv, transferBody("PREPARE", consumer.URL+"/notif", "old-9"))
	loc := resp.Header.Get("Location")
	_ = resp.Body.Close()
	url := srv.URL + loc[strings.Index(loc, "/nnwdaf"):]

	// Execute with a PERIODIC subscription: the adoption must also arm
	// the repetition-period timer.
	periodicTransfer := `{"subsTransInfos":[{"transReqType":"TRANSFER",` +
		`"consumerId":"` + consumerID + `",` +
		`"nwdafEvSub":{"eventSubscriptions":[{"event":"NF_LOAD","notificationMethod":"PERIODIC","repetitionPeriod":45,"nfTypes":["AMF"]}],` +
		`"notificationURI":"` + consumer.URL + `/notif","prevSub":{"subscriptionId":"old-9"}}}]}`
	putResp := doTransfer(t, http.MethodPut, url, periodicTransfer)
	_ = putResp.Body.Close()
	if putResp.StatusCode != http.StatusNoContent {
		t.Fatalf("PUT TRANSFER: status %d, want 204", putResp.StatusCode)
	}
	waitHit(t, hits) // transfer-form notification

	arms := sched.armCalls()
	if len(arms) != 1 || arms[0].op.After != 45*time.Second || arms[0].op.ID != server.TimerIDRepPeriod {
		t.Fatalf("Arm calls = %+v, want the adopted PERIODIC subscription armed at 45s", arms)
	}

	// The Individual transfer resource is gone.
	delResp := doTransfer(t, http.MethodDelete, url, "")
	_ = delResp.Body.Close()
	if delResp.StatusCode != http.StatusNotFound {
		t.Fatalf("DELETE after executed PUT: status %d, want 404 (resource removed)", delResp.StatusCode)
	}
}

// TestTransfer_Validation pins the §5.1.6.2.41 mandatory attributes
// and the documented narrowings as 400s, plus 404 for an unknown
// transferId.
func TestTransfer_Validation(t *testing.T) {
	h := server.New(newMemState(), nil)
	srv := httptest.NewServer(server.Router(h))
	defer srv.Close()

	cases := []struct {
		name, body string
	}{
		{"empty subsTransInfos", `{"subsTransInfos":[]}`},
		{"unknown transReqType", transferBody("MAYBE", "http://c/n", "")},
		{"missing consumerId",
			`{"subsTransInfos":[{"transReqType":"PREPARE","nwdafEvSub":{"eventSubscriptions":[{"event":"NF_LOAD"}],"notificationURI":"http://c/n"}}]}`},
		{"nwdafEvSub without notificationURI",
			`{"subsTransInfos":[{"transReqType":"PREPARE","consumerId":"` + consumerID + `","nwdafEvSub":{"eventSubscriptions":[{"event":"NF_LOAD"}]}}]}`},
		{"nwdafEvSub with unknown event",
			`{"subsTransInfos":[{"transReqType":"PREPARE","consumerId":"` + consumerID + `","nwdafEvSub":{"eventSubscriptions":[{"event":"NOPE"}],"notificationURI":"http://c/n"}}]}`},
		{"mixed transReqType (narrowed)",
			`{"subsTransInfos":[` +
				`{"transReqType":"PREPARE","consumerId":"` + consumerID + `","nwdafEvSub":{"eventSubscriptions":[{"event":"NF_LOAD"}],"notificationURI":"http://c/n"}},` +
				`{"transReqType":"TRANSFER","consumerId":"` + consumerID + `","nwdafEvSub":{"eventSubscriptions":[{"event":"NF_LOAD"}],"notificationURI":"http://c/n"}}]}`},
	}
	for _, tc := range cases {
		resp := postTransfer(t, srv, tc.body)
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusBadRequest {
			t.Errorf("%s: status %d, want 400", tc.name, resp.StatusCode)
		}
	}

	// Unknown transferId → 404 on PUT and DELETE.
	putResp := doTransfer(t, http.MethodPut,
		srv.URL+"/nnwdaf-eventssubscription/v1/transfers/nope",
		transferBody("PREPARE", "http://c/n", ""))
	_ = putResp.Body.Close()
	if putResp.StatusCode != http.StatusNotFound {
		t.Errorf("PUT unknown transferId: status %d, want 404", putResp.StatusCode)
	}
	delResp := doTransfer(t, http.MethodDelete,
		srv.URL+"/nnwdaf-eventssubscription/v1/transfers/nope", "")
	_ = delResp.Body.Close()
	if delResp.StatusCode != http.StatusNotFound {
		t.Errorf("DELETE unknown transferId: status %d, want 404", delResp.StatusCode)
	}
}
