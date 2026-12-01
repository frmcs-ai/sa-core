package server_test

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/go-chi/chi/v5"
	gen "github.com/makemytechnology/mmt-studio-core/codecs/gen/sbi/nudsf_datarepository"
	"github.com/makemytechnology/mmt-studio-core/nf/udsf/internal/server"
)

func TestMountedGeneratedServiceIdentityAndTypedAbsence(t *testing.T) {
	router := chi.NewRouter()
	router.Mount("/nudsf-dr/v1", server.Router(server.New(newMemStore(), nil)))
	srv := httptest.NewServer(router)
	defer srv.Close()
	client, err := gen.NewClientWithResponses(srv.URL + "/nudsf-dr/v1")
	if err != nil {
		t.Fatal(err)
	}
	identity, err := client.GetServiceIdentityWithResponse(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if identity.StatusCode() != http.StatusOK || identity.JSON200 == nil {
		t.Fatalf("identity status=%d", identity.StatusCode())
	}
	want := identity.JSON200
	if want.Contract != gen.MmtUdsfIdentityV1 || want.Service != gen.MmtUdsf || want.Api != gen.NudsfDrv1 || len(want.Capabilities) != 2 || want.Capabilities[0] != gen.RecordRead || want.Capabilities[1] != gen.FixtureContextReadback {
		t.Fatalf("invalid typed identity: %+v", want)
	}
	response, err := http.Get(srv.URL + "/nudsf-dr/v1/5gc/udm-amf-context/records/imsi-001010000000001")
	if err != nil {
		t.Fatal(err)
	}
	defer response.Body.Close()
	if response.StatusCode != 404 || response.Header.Get("Content-Type") != "application/problem+json" {
		t.Fatalf("absence status=%d content-type=%q", response.StatusCode, response.Header.Get("Content-Type"))
	}
	var problem struct {
		Status int    `json:"status"`
		Cause  string `json:"cause"`
	}
	if err := json.NewDecoder(response.Body).Decode(&problem); err != nil {
		t.Fatal(err)
	}
	if problem.Status != 404 || problem.Cause != "RECORD_NOT_FOUND" {
		t.Fatalf("wrong absence: %+v", problem)
	}
}
