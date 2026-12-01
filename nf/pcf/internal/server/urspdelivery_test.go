// Copyright (c) 2026 MakeMyTechnology. All rights reserved.

package server_test

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"

	up "github.com/makemytechnology/mmt-studio-core/codecs/gen/sbi/npcf_uepolicycontrol"
	udrgen "github.com/makemytechnology/mmt-studio-core/codecs/gen/sbi/nudr_datarepository"
	pcfclient "github.com/makemytechnology/mmt-studio-core/nf/pcf/internal/client"
	"github.com/makemytechnology/mmt-studio-core/nf/pcf/internal/server"
)

// fakeAMFDeliverer records the UE policy containers the PCF delivers.
type fakeAMFDeliverer struct {
	mu         sync.Mutex
	containers [][]byte
	supis      []string
}

type fakeUEPolicyUDR struct {
	section []byte
}

func (f *fakeUEPolicyUDR) GetSmPolicyData(context.Context, string) (*udrgen.SmPolicyData, error) {
	return nil, pcfclient.ErrNoPolicyData
}

func (f *fakeUEPolicyUDR) GetUePolicySet(context.Context, string) (*pcfclient.UePolicySet, error) {
	return &pcfclient.UePolicySet{UePolicySections: map[string]pcfclient.UePolicySection{
		"qualification-section": {
			// PLMN 310/260 BCD + UPSC 7, all provisioned rather than inferred.
			UPSI:                []byte{0x13, 0x00, 0x62, 0x00, 0x07},
			UePolicySectionInfo: append([]byte(nil), f.section...),
		},
	}}, nil
}

func (f *fakeAMFDeliverer) DeliverUEPolicy(_ context.Context, supi string, container []byte) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.supis = append(f.supis, supi)
	f.containers = append(f.containers, append([]byte(nil), container...))
	return nil
}

// TestPCF_URSPDelivery proves the PCF encodes a URSP into a MANAGE UE
// POLICY COMMAND (TS 24.501 §D.5.1) and delivers it via the AMF at UE
// policy association establishment (TS 23.502 §4.2.4.3).
func TestPCF_URSPDelivery(t *testing.T) {
	pol := loadTestPolicy(t)
	amf := &fakeAMFDeliverer{}
	section := []byte{0x00, 0x03, 0x01, 0xaa, 0xbb}
	h := server.New(pol, newMemState(), nil).
		WithUDR(&fakeUEPolicyUDR{section: section}).WithAMF(amf)
	srv := server.UEPolicyRouter(h)

	req := up.PolicyAssociationRequest{
		Supi:            "imsi-001010000000001",
		NotificationUri: "http://amf.test/cb",
	}
	raw, _ := json.Marshal(req)
	r := httptest.NewRequest(http.MethodPost, "/policies", bytes.NewReader(raw))
	rec := httptest.NewRecorder()
	srv.ServeHTTP(rec, r)
	if rec.Code != http.StatusCreated {
		t.Fatalf("CreateUEPolicyAssociation: status %d, want 201 (body %s)", rec.Code, rec.Body.String())
	}

	amf.mu.Lock()
	defer amf.mu.Unlock()
	if len(amf.containers) != 1 {
		t.Fatalf("AMF received %d containers, want 1", len(amf.containers))
	}
	if amf.supis[0] != "imsi-001010000000001" {
		t.Fatalf("delivered to supi %q, want the request SUPI", amf.supis[0])
	}
	// The container must be a well-formed MANAGE UE POLICY COMMAND carrying
	// the exact section provisioned in the UDR; the PCF must not synthesize a
	// DNN, PLMN, slice or precedence.
	c := amf.containers[0]
	if len(c) < 4 || c[1] != 0x01 /* MANAGE UE POLICY COMMAND */ {
		t.Fatalf("container is not a MANAGE UE POLICY COMMAND: % x", c[:minInt(len(c), 8)])
	}
	if !bytes.Contains(c, section) {
		t.Fatal("delivered container does not carry the provisioned UE policy section")
	}
}

func minInt(a, b int) int {
	if a < b {
		return a
	}
	return b
}
