// Copyright (c) 2026 MakeMyTechnology. All rights reserved.

package gmm

import (
	"bytes"
	"context"
	"testing"

	nas "github.com/makemytechnology/mmt-studio-core/codecs/gen/nas"
	"github.com/makemytechnology/mmt-studio-core/nf/amf/internal/nsmf"
	"github.com/makemytechnology/mmt-studio-core/nf/amf/internal/subscription"
)

func TestUnknownSubscribedDNNReturnsSecuredCause91WithoutCallingSMF(t *testing.T) {
	r := newRig(t)
	r.d.cfg.Nudm = pduCreateNudm{}
	u := securedRegisteredUE(t)
	r.seedUE(t, u)

	const psi = uint8(5)
	establishment, err := (&nas.PDUSessionEstablishmentRequest{
		PDUSessionID: psi,
		PTI:          7,
		IntegrityProtectionMaximumDataRate: nas.MaxDataRatePerUEForUserPlaneIntegrity{
			MaxUL: 0xff, MaxDL: 0xff,
		},
		PDUSessionType: &nas.PDUSessionType{Value: 1},
	}).Encode()
	if err != nil {
		t.Fatalf("encode establishment: %v", err)
	}
	ul := &nas.ULNASTransport{
		PayloadContainerType: nas.PayloadContainerType{Type: nas.PayloadContainerTypeN1SmInformation},
		PayloadContainer:     nas.PayloadContainer{Value: establishment},
		PDUSessionID:         &nas.FiveGMMCause{Value: psi},
		DNN:                  &nas.DNN{Value: "no-such-dnn.example"},
	}
	plain, err := ul.Encode()
	if err != nil {
		t.Fatalf("encode UL NAS TRANSPORT: %v", err)
	}
	secureUL := wrapUplinkForTest(t, securityCtxFromUE(u), SHTIntegrityCiphered, plain)
	out, err := r.d.DispatchSecuredUplink(context.Background(), u.AMFUENGAPID, u.RANUENGAPID, secureUL)
	if err != nil {
		t.Fatalf("DispatchSecuredUplink: %v", err)
	}
	if r.nsmf.createCalls != 0 {
		t.Fatalf("SMF CreateSMContext calls=%d, want zero", r.nsmf.createCalls)
	}
	wantPlain, err := EncodeDLNASTransportN1SMCause(establishment, psi, Cause5GMMDNNNotSupportedOrSubscribed)
	if err != nil {
		t.Fatalf("encode expected downlink: %v", err)
	}
	wantWire, err := WrapDownlinkSecure(securityCtxFromUE(u), SHTIntegrityCiphered, wantPlain)
	if err != nil {
		t.Fatalf("secure expected downlink: %v", err)
	}
	if out.Kind != OutcomeDownlinkSecure || !bytes.Equal(out.NASPDU, wantWire) {
		t.Fatalf("outcome kind/wire=%v/%x, want %v/%x", out.Kind, out.NASPDU, OutcomeDownlinkSecure, wantWire)
	}
	stored := r.loadUE(t, u.AMFUENGAPID)
	if stored.ULCount != u.ULCount+1 || stored.DLCount != u.DLCount+1 || len(stored.PDUSessions) != 0 {
		t.Fatalf("stored counts/sessions=%d/%d/%+v", stored.ULCount, stored.DLCount, stored.PDUSessions)
	}
}

type pduCreateNudm struct{}

func (pduCreateNudm) RegisterServingAMF(context.Context, string, int64) error { return nil }
func (pduCreateNudm) GetAccessAndMobilitySubscriptionData(context.Context, string) (subscription.AccessAndMobilityData, error) {
	return subscription.AccessAndMobilityData{}, nil
}
func (pduCreateNudm) GetSMFSelectionSubscriptionData(context.Context, string) (subscription.SMFSelectionData, error) {
	return subscription.SMFSelectionData{DNNsBySNSSAI: map[subscription.SNSSAI][]subscription.DNNInfo{
		{SST: 1, SD: "010203"}: {{DNN: "internet", Default: true}},
	}}, nil
}

// TS 29.502 V19.6.0 clause 5.2.2.2.1 returns the SMF's N1 response in
// SmContextCreateError. The AMF must preserve that codec message, advance
// the consumed uplink COUNT, and deliver it in a security-protected DL NAS
// TRANSPORT without recording a PDU-session context.
func TestCreateSMContextN1ErrorBecomesSecuredDownlink(t *testing.T) {
	r := newRig(t)
	r.d.cfg.Nudm = pduCreateNudm{}
	u := securedRegisteredUE(t)
	r.seedUE(t, u)

	const psi = uint8(5)
	statusN1, err := (&nas.FivegsmStatus{
		PDUSessionID: psi,
		PTI:          0,
		Cause5GSM:    nas.FiveGSMCause{Value: 81},
	}).Encode()
	if err != nil {
		t.Fatalf("encode 5GSM STATUS: %v", err)
	}
	r.nsmf.createErr = &nsmf.CreateError{
		Status: 403, Cause: "N1_SM_ERROR", N1SM: statusN1,
	}
	establishment, err := (&nas.PDUSessionEstablishmentRequest{
		PDUSessionID: psi,
		PTI:          0,
		IntegrityProtectionMaximumDataRate: nas.MaxDataRatePerUEForUserPlaneIntegrity{
			MaxUL: 0xff, MaxDL: 0xff,
		},
		PDUSessionType: &nas.PDUSessionType{Value: 1},
	}).Encode()
	if err != nil {
		t.Fatalf("encode establishment: %v", err)
	}
	secureUL := ulNASTransportWith(t, securityCtxFromUE(u), psi, establishment)
	out, err := r.d.DispatchSecuredUplink(context.Background(), u.AMFUENGAPID, u.RANUENGAPID, secureUL)
	if err != nil {
		t.Fatalf("DispatchSecuredUplink: %v", err)
	}
	if out.Kind != OutcomeDownlinkSecure || len(out.NASPDU) == 0 {
		t.Fatalf("outcome=%+v, want secured downlink", out)
	}
	stored := r.loadUE(t, u.AMFUENGAPID)
	if stored.ULCount != u.ULCount+1 || stored.DLCount != u.DLCount+1 {
		t.Fatalf("counts UL/DL=%d/%d, want %d/%d",
			stored.ULCount, stored.DLCount, u.ULCount+1, u.DLCount+1)
	}
	if len(stored.PDUSessions) != 0 {
		t.Fatalf("rejected create recorded PDU sessions: %+v", stored.PDUSessions)
	}
}
