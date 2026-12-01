// Copyright (c) 2026 MakeMyTechnology. All rights reserved.

package nwdaf_test

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/testcontainers/testcontainers-go"
	"github.com/testcontainers/testcontainers-go/wait"

	es "github.com/makemytechnology/mmt-studio-core/codecs/gen/sbi/nnwdaf_eventssubscription"
	"github.com/makemytechnology/mmt-studio-core/nf/nwdaf"
	"github.com/makemytechnology/mmt-studio-core/nf/udsf"
	"github.com/makemytechnology/mmt-studio-core/platform/leader"
	"github.com/makemytechnology/mmt-studio-core/platform/state"
)

func startEtcd(t *testing.T, ctx context.Context) (string, func()) {
	t.Helper()
	req := testcontainers.ContainerRequest{
		// gcr.io/etcd-development is the upstream-published etcd
		// dev image (same as nf/smsf/smtimers_test.go).
		Image:        "gcr.io/etcd-development/etcd:v3.5.16",
		ExposedPorts: []string{"2379/tcp"},
		Cmd: []string{
			"/usr/local/bin/etcd",
			"--listen-client-urls=http://0.0.0.0:2379",
			"--advertise-client-urls=http://0.0.0.0:2379",
		},
		WaitingFor: wait.ForLog("ready to serve client requests").WithStartupTimeout(60 * time.Second),
	}
	c, err := testcontainers.GenericContainer(ctx, testcontainers.GenericContainerRequest{
		ContainerRequest: req, Started: true,
	})
	if err != nil {
		t.Skipf("skip: cannot start etcd (Docker?): %v", err)
	}
	host, _ := c.Host(ctx)
	port, _ := c.MappedPort(ctx, "2379")
	return host + ":" + port.Port(), func() { _ = testcontainers.TerminateContainer(c) }
}

// TestNWDAF_PeriodicNotifications_Etcd drives the repetition-period
// path end to end on the wire: Valkey → UDSF → etcd → NWDAF (scheduler
// wired) → fake consumer.
//
//   - Subscribe with notificationMethod PERIODIC (TS 29.520
//     §5.1.6.3.3) + repetitionPeriod arms the persistent timer on the
//     etcd scheduler (a 1s period is floored to the operational 10s).
//   - With NO GetAnalytics traffic at all, the etcd timer fires on the
//     leader and the consumer receives an
//     NnwdafEventsSubscriptionNotification with the current NF_LOAD
//     analytics (§5.1.6.2.4) — twice, proving the self-re-arm.
//   - Unsubscribe cancels the timer: no further notifications arrive.
func TestNWDAF_PeriodicNotifications_Etcd(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()

	valkeyEP, downVK := startValkey(t, ctx)
	defer downVK()
	etcdEP, downEtcd := startEtcd(t, ctx)
	defer downEtcd()

	udsfApp, err := udsf.NewWithValkey(valkeyEP, "127.0.0.1:0", "127.0.0.1:0", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("udsf.NewWithValkey: %v", err)
	}
	udsfCtx, cancelUDSF := context.WithCancel(context.Background())
	udsfDone := make(chan error, 1)
	go func() { udsfDone <- udsfApp.Run(udsfCtx) }()
	defer func() { cancelUDSF(); <-udsfDone }()
	waitReady(t, udsfApp.ProbeAddr())
	udsfEP := "http://" + udsfApp.SBIAddr()

	// The analytics consumer — records every periodic notification.
	var mu sync.Mutex
	var notifs []es.NnwdafEventsSubscriptionNotification
	consumer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var n es.NnwdafEventsSubscriptionNotification
		if err := json.NewDecoder(r.Body).Decode(&n); err != nil {
			t.Errorf("consumer: decode notification: %v", err)
		}
		mu.Lock()
		notifs = append(notifs, n)
		mu.Unlock()
		w.WriteHeader(http.StatusNoContent) // §4.2.2.4.2
	}))
	defer consumer.Close()
	captured := func() []es.NnwdafEventsSubscriptionNotification {
		mu.Lock()
		defer mu.Unlock()
		return append([]es.NnwdafEventsSubscriptionNotification(nil), notifs...)
	}

	app, err := nwdaf.New(nwdaf.Config{
		UDSF: state.Config{
			Endpoint:        udsfEP,
			APIVersion:      "v1",
			RequestTimeout:  5 * time.Second,
			DialTimeout:     2 * time.Second,
			IdleConnTimeout: 10 * time.Second,
		},
		Etcd: leader.Config{
			Endpoints:        []string{etcdEP},
			DialTimeout:      5 * time.Second,
			SessionTTL:       5,
			OperationTimeout: 3 * time.Second,
		},
		SchedulerPrefix: "/mmt/nwdaf-test/timers/",
		SBIAddr:         "127.0.0.1:0",
		ProbeAddr:       "127.0.0.1:0",
		MetricsAddr:     "127.0.0.1:0",
	})
	if err != nil {
		t.Fatalf("nwdaf.New: %v", err)
	}
	appCtx, cancelApp := context.WithCancel(context.Background())
	appDone := make(chan error, 1)
	go func() { appDone <- app.Run(appCtx) }()
	defer func() { cancelApp(); <-appDone }()
	waitReady(t, app.ProbeAddr())

	// Subscribe PERIODIC: repetitionPeriod=1 is floored to the 10s
	// operational minimum, keeping the test fast without exercising a
	// pathological period in etcd.
	raw := []byte(`{"eventSubscriptions":[{"event":"NF_LOAD","notificationMethod":"PERIODIC","repetitionPeriod":1,"nfTypes":["SMF"]}],` +
		`"notificationURI":"` + consumer.URL + `/callbacks/analytics"}`)
	resp, err := http.Post("http://"+app.SBIAddr()+"/nnwdaf-eventssubscription/v1/subscriptions",
		"application/json", bytes.NewReader(raw))
	if err != nil {
		t.Fatalf("POST subscriptions: %v", err)
	}
	loc := resp.Header.Get("Location")
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("POST subscriptions: status %d, want 201", resp.StatusCode)
	}
	subID := loc[strings.LastIndex(loc, "/")+1:]

	// Two fires ≈ 20s: the first proves the etcd timer fires with NO
	// analytics traffic; the second proves the fire re-armed itself.
	deadline := time.Now().Add(45 * time.Second)
	for time.Now().Before(deadline) {
		if len(captured()) >= 2 {
			break
		}
		time.Sleep(250 * time.Millisecond)
	}
	got := captured()
	if len(got) < 2 {
		t.Fatalf("consumer received %d periodic notifications, want ≥2 (fire + re-armed fire)", len(got))
	}
	first := got[0]
	if first.SubscriptionId != subID {
		t.Errorf("notification subscriptionId = %s, want %s", first.SubscriptionId, subID)
	}
	if first.EventNotifications == nil || len(*first.EventNotifications) != 1 {
		t.Fatalf("eventNotifications = %+v, want 1 entry", first.EventNotifications)
	}
	ev := (*first.EventNotifications)[0]
	if ev.Event != es.NFLOAD {
		t.Errorf("event = %s, want NF_LOAD", ev.Event)
	}
	if ev.NfLoadLevelInfos == nil || len(*ev.NfLoadLevelInfos) != 1 || (*ev.NfLoadLevelInfos)[0].NfType != "SMF" {
		t.Errorf("nfLoadLevelInfos = %+v, want one SMF entry (the subscription's nfTypes subject)", ev.NfLoadLevelInfos)
	}
	if ev.TimeStampGen == nil {
		t.Errorf("timeStampGen missing — the fire must deliver a computed analytic")
	}

	// Unsubscribe cancels the timer — no further notifications.
	req, _ := http.NewRequest(http.MethodDelete,
		"http://"+app.SBIAddr()+"/nnwdaf-eventssubscription/v1/subscriptions/"+subID, nil)
	delResp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("DELETE subscription: %v", err)
	}
	_ = delResp.Body.Close()
	if delResp.StatusCode != http.StatusNoContent {
		t.Fatalf("DELETE: status %d, want 204", delResp.StatusCode)
	}
	// One in-flight fire may still race the DELETE; after the settle
	// window the count must stop moving for a full period + slack.
	time.Sleep(2 * time.Second)
	base := len(captured())
	time.Sleep(13 * time.Second)
	if after := len(captured()); after != base {
		t.Fatalf("periodic notifications kept arriving after Unsubscribe: %d -> %d", base, after)
	}
}
