// Copyright (c) 2026 MakeMyTechnology. All rights reserved.

package server

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	nas "github.com/makemytechnology/mmt-studio-core/codecs/gen/nas"
	gen "github.com/makemytechnology/mmt-studio-core/codecs/gen/sbi/nsmf_pdusession"
	"github.com/makemytechnology/mmt-studio-core/infra/sbi"
)

// TS 24.501 V19.6.2 clause 7.3.1(c) requires 5GSM STATUS cause #81
// when a PDU SESSION ESTABLISHMENT REQUEST carries unassigned PTI zero.
// TS 29.502 V19.6.0 clause 5.2.2.2.1 carries that N1 response in the
// failed Create SM Context response. Nil downstream dependencies prove
// the invalid transaction cannot reach subscription, policy, IPAM or N4.
func TestCreateUnassignedPTIReturnsCodecStatus81WithoutStartingSession(t *testing.T) {
	n1, err := (&nas.PDUSessionEstablishmentRequest{
		PDUSessionID: 5,
		PTI:          0,
		IntegrityProtectionMaximumDataRate: nas.MaxDataRatePerUEForUserPlaneIntegrity{
			MaxUL: 0xff, MaxDL: 0xff,
		},
		PDUSessionType: &nas.PDUSessionType{Value: 1},
	}).Encode()
	if err != nil {
		t.Fatalf("encode establishment request: %v", err)
	}
	metadata, err := json.Marshal(map[string]any{
		"supi":           "imsi-001010000000001",
		"pduSessionId":   5,
		"dnn":            "internet",
		"anType":         "3GPP_ACCESS",
		"servingNetwork": map[string]any{"mcc": "001", "mnc": "01"},
		"servingNfId":    "9f7d5a3c-1b2e-4d6f-8a90-123456789abc",
		"n1SmMsg":        map[string]any{"contentId": "n1SmMsg"},
	})
	if err != nil {
		t.Fatalf("encode create metadata: %v", err)
	}
	contentType, body, err := sbi.BuildRelated(metadata, []sbi.BinaryPart{{
		ContentID: "n1SmMsg", ContentType: sbi.ContentType5GNAS, Body: n1,
	}})
	if err != nil {
		t.Fatalf("build create multipart: %v", err)
	}
	req := httptest.NewRequest(http.MethodPost, "/sm-contexts", bytes.NewReader(body))
	req.Header.Set("Content-Type", contentType)
	w := httptest.NewRecorder()
	Router(New(Config{DefaultQFI: 1}, nil, nil, nil, nil, nil, nil)).ServeHTTP(w, req)
	if w.Code != http.StatusForbidden {
		t.Fatalf("status=%d body=%s, want 403", w.Code, w.Body.String())
	}

	related, err := sbi.ParseRelated(w.Header().Get("Content-Type"), w.Body)
	if err != nil {
		t.Fatalf("parse SmContextCreateError: %v", err)
	}
	var createErr gen.SmContextCreateError
	if err := json.Unmarshal(related.JSON, &createErr); err != nil {
		t.Fatalf("decode SmContextCreateError: %v", err)
	}
	if createErr.Error.Cause == nil || *createErr.Error.Cause != causeN1SMError {
		t.Fatalf("cause=%v, want %s", createErr.Error.Cause, causeN1SMError)
	}
	if createErr.N1SmMsg == nil {
		t.Fatal("SmContextCreateError omitted n1SmMsg reference")
	}
	statusRaw := related.Binary[createErr.N1SmMsg.ContentId]
	if len(statusRaw) != 5 || statusRaw[0] != 0x2e || statusRaw[1] != 5 ||
		statusRaw[2] != 0 || statusRaw[3] != nas.MessageTypeFivegsmStatus {
		t.Fatalf("5GSM STATUS header=%x", statusRaw)
	}
	var status nas.FivegsmStatus
	if err := status.Decode(statusRaw[4:]); err != nil {
		t.Fatalf("decode 5GSM STATUS: %v", err)
	}
	if status.Cause5GSM.Value != gsmCauseInvalidPTI {
		t.Fatalf("5GSM cause=%d, want %d", status.Cause5GSM.Value, gsmCauseInvalidPTI)
	}
}
