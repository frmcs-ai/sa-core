// Copyright (c) 2026 MakeMyTechnology. All rights reserved.

package udr_test

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/testcontainers/testcontainers-go"
	tcpostgres "github.com/testcontainers/testcontainers-go/modules/postgres"
	"github.com/testcontainers/testcontainers-go/wait"

	gen "github.com/makemytechnology/mmt-studio-core/codecs/gen/sbi/nudr_datarepository"
	"github.com/makemytechnology/mmt-studio-core/nf/udr"
	"github.com/makemytechnology/mmt-studio-core/nf/udr/internal/store"
	"github.com/makemytechnology/mmt-studio-core/platform/db"
)

func startPostgres(t *testing.T, ctx context.Context) (dsn string, teardown func()) {
	t.Helper()
	container, err := tcpostgres.Run(ctx,
		"postgres:16-alpine",
		tcpostgres.WithDatabase("mmt_udr_test"),
		tcpostgres.WithUsername("mmt"),
		tcpostgres.WithPassword("mmt-password"),
		testcontainers.WithWaitStrategy(
			wait.ForLog("database system is ready to accept connections").
				WithOccurrence(2).
				WithStartupTimeout(60*time.Second),
		),
	)
	if err != nil {
		t.Skipf("skip: cannot start postgres (Docker?): %v", err)
	}
	dsn, err = container.ConnectionString(ctx, "sslmode=disable")
	if err != nil {
		_ = testcontainers.TerminateContainer(container)
		t.Fatalf("get DSN: %v", err)
	}
	return dsn, func() { _ = testcontainers.TerminateContainer(container) }
}

func startApp(t *testing.T, dsn string) (app *udr.App, cancel context.CancelFunc, done <-chan error) {
	t.Helper()
	t.Setenv(db.MigrateDSNEnv, dsn)
	cfg := udr.Config{
		DB: db.Config{
			DSN:               dsn,
			MaxConns:          4,
			MinConns:          1,
			ConnectTimeout:    5 * time.Second,
			HealthCheckPeriod: 5 * time.Second,
		},
		SBIAddr:     "127.0.0.1:0",
		ProbeAddr:   "127.0.0.1:0",
		MetricsAddr: "127.0.0.1:0",
	}
	a, err := udr.New(cfg)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	ctx, can := context.WithCancel(context.Background())
	exit := make(chan error, 1)
	go func() { exit <- a.Run(ctx) }()

	deadline := time.Now().Add(30 * time.Second)
	for time.Now().Before(deadline) {
		resp, err := http.Get("http://" + a.ProbeAddr() + "/readyz")
		if err == nil {
			_ = resp.Body.Close()
			if resp.StatusCode == http.StatusOK {
				return a, can, exit
			}
		}
		time.Sleep(100 * time.Millisecond)
	}
	can()
	<-exit
	t.Fatal("UDR never became ready within 30s")
	return nil, nil, nil
}

const authSubURL = "/subscription-data/%s/authentication-data/authentication-subscription"
const amDataURL = "/subscription-data/%s/00101/provisioned-data/am-data"
const smfSelURL = "/subscription-data/%s/00101/provisioned-data/smf-selection-subscription-data"
const amfCtxURL = "/subscription-data/%s/context-data/amf-3gpp-access"
const smDataURL = "/subscription-data/%s/00101/provisioned-data/sm-data"

// TestUDR_SmData_ProvisionThenQuery drives the Session Management
// Subscription Data path end-to-end (PUT then GET) through real HTTP +
// Postgres, asserting the per-DNN config array round-trips.
func TestUDR_SmData_ProvisionThenQuery(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	dsn, down := startPostgres(t, ctx)
	defer down()

	app, shutdown, done := startApp(t, dsn)
	defer func() { shutdown(); <-done }()

	const supi = "imsi-001010000000010"
	body := []byte(`[{"singleNssai":{"sst":1,"sd":"000001"},"dnnConfigurations":` +
		`{"internet":{"pduSessionTypes":{"defaultSessionType":"IPV4","allowedSessionTypes":["IPV4","IPV4V6"]},` +
		`"sscModes":{"defaultSscMode":"SSC_MODE_1"},"sessionAmbr":{"uplink":"1 Gbps","downlink":"2 Gbps"}}}}]`)

	req, _ := http.NewRequest(http.MethodPut,
		"http://"+app.SBIAddr()+fmt.Sprintf(smDataURL, supi), bytes.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	putResp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("PUT: %v", err)
	}
	_ = putResp.Body.Close()
	if putResp.StatusCode != http.StatusNoContent {
		t.Fatalf("PUT status=%d, want 204", putResp.StatusCode)
	}

	getResp, err := http.Get("http://" + app.SBIAddr() + fmt.Sprintf(smDataURL, supi))
	if err != nil {
		t.Fatalf("GET: %v", err)
	}
	defer getResp.Body.Close()
	if getResp.StatusCode != http.StatusOK {
		t.Fatalf("GET status=%d, want 200", getResp.StatusCode)
	}
	var got []struct {
		SingleNssai struct {
			Sst int    `json:"sst"`
			Sd  string `json:"sd"`
		} `json:"singleNssai"`
		DnnConfigurations map[string]struct {
			PduSessionTypes struct {
				DefaultSessionType string `json:"defaultSessionType"`
			} `json:"pduSessionTypes"`
		} `json:"dnnConfigurations"`
	}
	if err := json.NewDecoder(getResp.Body).Decode(&got); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if len(got) != 1 || got[0].SingleNssai.Sst != 1 || got[0].SingleNssai.Sd != "000001" {
		t.Fatalf("singleNssai not round-tripped: %+v", got)
	}
	cfg, ok := got[0].DnnConfigurations["internet"]
	if !ok || cfg.PduSessionTypes.DefaultSessionType != "IPV4" {
		t.Errorf("DNN config lost: %+v", got[0].DnnConfigurations)
	}
}

// TestUDR_AmfContext_StoreGetDelete drives the AMF registration context
// path end-to-end (PUT → GET → DELETE → GET-404) through real HTTP +
// Postgres.
func TestUDR_AmfContext_StoreGetDelete(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	dsn, down := startPostgres(t, ctx)
	defer down()

	app, shutdown, done := startApp(t, dsn)
	defer func() { shutdown(); <-done }()

	const supi = "imsi-001010000000009"
	url := "http://" + app.SBIAddr() + fmt.Sprintf(amfCtxURL, supi)
	body := []byte(`{"amfInstanceId":"11111111-1111-1111-1111-111111111111",` +
		`"deregCallbackUri":"http://amf/dereg","guami":{"plmnId":{"mcc":"001","mnc":"01"},"amfId":"020040"},"ratType":"NR"}`)

	// PUT (store).
	req, _ := http.NewRequest(http.MethodPut, url, bytes.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	putResp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("PUT: %v", err)
	}
	_ = putResp.Body.Close()
	if putResp.StatusCode != http.StatusNoContent {
		t.Fatalf("PUT status=%d, want 204", putResp.StatusCode)
	}

	// GET.
	getResp, err := http.Get(url)
	if err != nil {
		t.Fatalf("GET: %v", err)
	}
	var reg struct {
		AmfInstanceId string `json:"amfInstanceId"`
	}
	_ = json.NewDecoder(getResp.Body).Decode(&reg)
	_ = getResp.Body.Close()
	if getResp.StatusCode != http.StatusOK || reg.AmfInstanceId != "11111111-1111-1111-1111-111111111111" {
		t.Fatalf("GET status=%d amfInstanceId=%q", getResp.StatusCode, reg.AmfInstanceId)
	}

	// DELETE.
	delReq, _ := http.NewRequest(http.MethodDelete, url, nil)
	delResp, err := http.DefaultClient.Do(delReq)
	if err != nil {
		t.Fatalf("DELETE: %v", err)
	}
	_ = delResp.Body.Close()
	if delResp.StatusCode != http.StatusNoContent {
		t.Fatalf("DELETE status=%d, want 204", delResp.StatusCode)
	}

	// GET now 404.
	g2, err := http.Get(url)
	if err != nil {
		t.Fatalf("GET2: %v", err)
	}
	_ = g2.Body.Close()
	if g2.StatusCode != http.StatusNotFound {
		t.Errorf("GET after delete status=%d, want 404", g2.StatusCode)
	}
}

// TestUDR_SmfSelData_ProvisionThenQuery drives the SMF Selection
// Subscription Data path end-to-end (PUT then GET) through real HTTP +
// Postgres, asserting the per-S-NSSAI DNN infos round-trip.
func TestUDR_SmfSelData_ProvisionThenQuery(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	dsn, down := startPostgres(t, ctx)
	defer down()

	app, shutdown, done := startApp(t, dsn)
	defer func() { shutdown(); <-done }()

	const supi = "imsi-001010000000008"
	body := []byte(`{"subscribedSnssaiInfos":{"1-000001":{"dnnInfos":[` +
		`{"dnn":"internet","defaultDnnIndicator":true},{"dnn":"ims"}]}}}`)

	req, _ := http.NewRequest(http.MethodPut,
		"http://"+app.SBIAddr()+fmt.Sprintf(smfSelURL, supi), bytes.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	putResp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("PUT: %v", err)
	}
	_ = putResp.Body.Close()
	if putResp.StatusCode != http.StatusNoContent {
		t.Fatalf("PUT status=%d, want 204", putResp.StatusCode)
	}

	getResp, err := http.Get("http://" + app.SBIAddr() + fmt.Sprintf(smfSelURL, supi))
	if err != nil {
		t.Fatalf("GET: %v", err)
	}
	defer getResp.Body.Close()
	if getResp.StatusCode != http.StatusOK {
		t.Fatalf("GET status=%d, want 200", getResp.StatusCode)
	}
	var got struct {
		SubscribedSnssaiInfos map[string]struct {
			DnnInfos []struct {
				Dnn                 string `json:"dnn"`
				DefaultDnnIndicator bool   `json:"defaultDnnIndicator"`
			} `json:"dnnInfos"`
		} `json:"subscribedSnssaiInfos"`
	}
	if err := json.NewDecoder(getResp.Body).Decode(&got); err != nil {
		t.Fatalf("decode: %v", err)
	}
	info, ok := got.SubscribedSnssaiInfos["1-000001"]
	if !ok || len(info.DnnInfos) != 2 {
		t.Fatalf("dnnInfos not round-tripped: %+v", got.SubscribedSnssaiInfos)
	}
	if info.DnnInfos[0].Dnn != "internet" || !info.DnnInfos[0].DefaultDnnIndicator {
		t.Errorf("default DNN lost: %+v", info.DnnInfos[0])
	}
}

// TestUDR_AmData_ProvisionThenQuery drives the Access and Mobility
// Subscription Data path end-to-end through the real HTTP surface +
// Postgres: PUT (CreateAmData, provisioning) then GET (QueryAmData),
// asserting the subscribed NSSAI + UE-AMBR round-trip intact.
func TestUDR_AmData_ProvisionThenQuery(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	dsn, down := startPostgres(t, ctx)
	defer down()

	app, shutdown, done := startApp(t, dsn)
	defer func() { shutdown(); <-done }()

	const supi = "imsi-001010000000007"
	body := []byte(`{"subscribedUeAmbr":{"uplink":"1 Gbps","downlink":"2 Gbps"},` +
		`"nssai":{"defaultSingleNssais":[{"sst":1}],"singleNssais":[{"sst":1,"sd":"000001"},{"sst":2}]}}`)

	// PUT (provision).
	req, _ := http.NewRequest(http.MethodPut,
		"http://"+app.SBIAddr()+fmt.Sprintf(amDataURL, supi), bytes.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	putResp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("PUT: %v", err)
	}
	_ = putResp.Body.Close()
	if putResp.StatusCode != http.StatusNoContent {
		t.Fatalf("PUT status=%d, want 204", putResp.StatusCode)
	}

	// GET (query).
	getResp, err := http.Get("http://" + app.SBIAddr() + fmt.Sprintf(amDataURL, supi))
	if err != nil {
		t.Fatalf("GET: %v", err)
	}
	defer getResp.Body.Close()
	if getResp.StatusCode != http.StatusOK {
		t.Fatalf("GET status=%d, want 200", getResp.StatusCode)
	}
	var got struct {
		SubscribedUeAmbr *struct{ Uplink, Downlink string } `json:"subscribedUeAmbr"`
		Nssai            *struct {
			DefaultSingleNssais []struct {
				Sst int
				Sd  string
			} `json:"defaultSingleNssais"`
			SingleNssais []struct {
				Sst int
				Sd  string
			} `json:"singleNssais"`
		} `json:"nssai"`
	}
	if err := json.NewDecoder(getResp.Body).Decode(&got); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if got.SubscribedUeAmbr == nil || got.SubscribedUeAmbr.Uplink != "1 Gbps" {
		t.Errorf("UE-AMBR not round-tripped: %+v", got.SubscribedUeAmbr)
	}
	if got.Nssai == nil || len(got.Nssai.DefaultSingleNssais) != 1 || len(got.Nssai.SingleNssais) != 2 {
		t.Fatalf("NSSAI not round-tripped: %+v", got.Nssai)
	}
	if got.Nssai.SingleNssais[0].Sd != "000001" {
		t.Errorf("SD lost: %+v", got.Nssai.SingleNssais[0])
	}
}

func TestUDR_QueryAuthSubsData_NotFound(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	dsn, down := startPostgres(t, ctx)
	defer down()

	app, shutdown, done := startApp(t, dsn)
	defer func() { shutdown(); <-done }()

	resp, err := http.Get("http://" + app.SBIAddr() + fmt.Sprintf(authSubURL, "imsi-001010000000000"))
	if err != nil {
		t.Fatalf("GET: %v", err)
	}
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

func TestUDR_PutThenQuery_RoundTrip(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	dsn, down := startPostgres(t, ctx)
	defer down()

	app, shutdown, done := startApp(t, dsn)
	defer func() { shutdown(); <-done }()

	// Seed a row via the Storage layer directly — there's no admin
	// HTTP API in Phase 1; provisioning is "out of band" (operator
	// migration scripts or a separate provisioning NF).
	postgresStore := store.NewPostgres(app.Pool())
	supi := "imsi-001010000000001"
	seed := store.AuthSubscription{
		Supi:                          supi,
		AuthenticationMethod:          store.AuthMethod5GAKA,
		EncPermanentKey:               "enc-k-base64",
		EncOpcKey:                     "enc-opc-base64",
		AlgorithmId:                   "milenage",
		AuthenticationManagementField: "8000",
		SequenceNumber: store.SequenceNumber{
			SqnScheme: "GENERAL",
			Sqn:       "000000000020",
			IndLength: 5,
		},
	}
	if err := postgresStore.Put(ctx, seed); err != nil {
		t.Fatalf("seed Put: %v", err)
	}

	resp, err := http.Get("http://" + app.SBIAddr() + fmt.Sprintf(authSubURL, supi))
	if err != nil {
		t.Fatalf("GET: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status=%d, want 200", resp.StatusCode)
	}
	var got gen.AuthenticationSubscription
	if err := json.NewDecoder(resp.Body).Decode(&got); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if got.AuthenticationMethod != "5G_AKA" {
		t.Errorf("authenticationMethod=%q, want 5G_AKA", got.AuthenticationMethod)
	}
	if got.EncPermanentKey == nil || *got.EncPermanentKey != "enc-k-base64" {
		t.Error("encPermanentKey not round-tripped")
	}
	if got.EncOpcKey == nil || *got.EncOpcKey != "enc-opc-base64" {
		t.Error("encOpcKey not round-tripped")
	}
	if got.SequenceNumber == nil || got.SequenceNumber.Sqn == nil ||
		*got.SequenceNumber.Sqn != "000000000020" {
		t.Errorf("sqn not round-tripped: %+v", got.SequenceNumber)
	}
}

func TestUDR_ModifyAuthentication_PatchSQN(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	dsn, down := startPostgres(t, ctx)
	defer down()

	app, shutdown, done := startApp(t, dsn)
	defer func() { shutdown(); <-done }()

	postgresStore := store.NewPostgres(app.Pool())
	supi := "imsi-001010000000001"
	_ = postgresStore.Put(ctx, store.AuthSubscription{
		Supi:                 supi,
		AuthenticationMethod: store.AuthMethod5GAKA,
		SequenceNumber: store.SequenceNumber{
			SqnScheme: "GENERAL",
			Sqn:       "000000000000",
			IndLength: 5,
		},
	})

	// PATCH replace /sequenceNumber/sqn → new floor.
	patches := `[{"op":"replace","path":"/sequenceNumber/sqn","value":"0000000000FF"}]`
	req, _ := http.NewRequest(http.MethodPatch,
		"http://"+app.SBIAddr()+fmt.Sprintf(authSubURL, supi),
		strings.NewReader(patches))
	req.Header.Set("Content-Type", "application/json-patch+json")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("PATCH: %v", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusNoContent {
		t.Fatalf("PATCH status=%d, want 204", resp.StatusCode)
	}

	// Verify via store that the SQN was updated.
	got, err := postgresStore.Get(ctx, supi)
	if err != nil {
		t.Fatalf("post-patch Get: %v", err)
	}
	if got.SequenceNumber.Sqn != "0000000000FF" {
		t.Errorf("sqn after patch=%q, want 0000000000FF", got.SequenceNumber.Sqn)
	}
}

func TestUDR_ModifyAuthentication_UnsupportedPatch(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	dsn, down := startPostgres(t, ctx)
	defer down()

	app, shutdown, done := startApp(t, dsn)
	defer func() { shutdown(); <-done }()

	postgresStore := store.NewPostgres(app.Pool())
	supi := "imsi-001010000000001"
	_ = postgresStore.Put(ctx, store.AuthSubscription{
		Supi:                 supi,
		AuthenticationMethod: store.AuthMethod5GAKA,
	})

	// "add" op is rejected — Phase 1 only allows "replace" of SQN
	// fields.
	patches := `[{"op":"add","path":"/sequenceNumber/sqn","value":"0000000000FF"}]`
	req, _ := http.NewRequest(http.MethodPatch,
		"http://"+app.SBIAddr()+fmt.Sprintf(authSubURL, supi),
		bytes.NewReader([]byte(patches)))
	req.Header.Set("Content-Type", "application/json-patch+json")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("PATCH: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusBadRequest {
		t.Errorf("status=%d, want 400", resp.StatusCode)
	}
	var pd struct {
		Cause string `json:"cause"`
	}
	_ = json.NewDecoder(resp.Body).Decode(&pd)
	if pd.Cause != "UNSUPPORTED_PATCH" {
		t.Errorf("cause=%q, want UNSUPPORTED_PATCH", pd.Cause)
	}
}

func TestUDR_Probes(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	dsn, down := startPostgres(t, ctx)
	defer down()

	app, shutdown, done := startApp(t, dsn)
	defer func() { shutdown(); <-done }()

	resp, err := http.Get("http://" + app.ProbeAddr() + "/readyz")
	if err != nil {
		t.Fatalf("GET /readyz: %v", err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		t.Errorf("/readyz status=%d, want 200", resp.StatusCode)
	}
}
