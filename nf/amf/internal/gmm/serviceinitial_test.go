// Copyright (c) 2026 MakeMyTechnology. All rights reserved.

// serviceinitial_test.go — dispatcher-level tests for the Service
// Request arriving via InitialUEMessage (TS 24.501 §5.6.1, TS 38.413
// §8.6.1): TMSI-index resolution, §5.6.1 integrity validation under
// the stored context, and the new-RAN-UE-NGAP-ID rebind.
package gmm

import (
	"context"
	"errors"
	"fmt"
	"testing"

	"github.com/makemytechnology/mmt-studio-core/platform/state"
)

// plainServiceRequest builds the inner SERVICE REQUEST (TS 24.501
// §8.2.16): header ‖ ngKSI/service-type ‖ LV-E 5G-S-TMSI (type 4:
// AMF Set ID + Pointer + 4-byte 5G-TMSI).
func plainServiceRequest(tmsi []byte) []byte {
	stmsi := []byte{0xF4, 0x00, 0x40} // type=4, AMF Set ID 1, pointer 0
	stmsi = append(stmsi, tmsi...)
	out := []byte{0x7E, 0x00, 0x4C, 0x11} // ngKSI=1, service type=1 (data)
	out = append(out, byte(len(stmsi)>>8), byte(len(stmsi)&0xFF))
	out = append(out, stmsi...)
	return out
}

// TestServiceRequestInitial_ResolvedByTMSI — a CM-IDLE UE's secured
// Service Request is resolved via the TMSI index, integrity-checked,
// answered with Service Accept, and the SUPI index is refreshed with
// the NEW RAN-UE-NGAP-ID.
func TestServiceRequestInitial_ResolvedByTMSI(t *testing.T) {
	r := newRig(t)
	ctx := context.Background()
	u := securedRegisteredUE(t)
	u.CMIdle = true
	u.PDUSessions = []PDUSessionRef{{PDUSessionID: 5, SmContextRef: "ref-5"}}
	r.seedUE(t, u)
	tmsiHex := fmt.Sprintf("%x", u.GUTITMSI)
	if err := WriteTMSIIndex(ctx, r.st, tmsiHex, UEIndex{
		AMFUENGAPID: u.AMFUENGAPID, RANUENGAPID: u.RANUENGAPID,
	}); err != nil {
		t.Fatalf("seed TMSI index: %v", err)
	}

	const newRanID = int64(4242)
	sec := securityCtxFromUE(u)
	pdu := wrapUplinkForTest(t, sec, SHTIntegrityOnly, plainServiceRequest(u.GUTITMSI))

	out, err := r.d.DispatchServiceRequestInitial(ctx, tmsiHex, newRanID, pdu)
	if err != nil {
		t.Fatalf("DispatchServiceRequestInitial: %v", err)
	}
	if out.Kind != OutcomeDownlinkSecure || out.AMFUENGAPID != u.AMFUENGAPID || out.RANUENGAPID != newRanID {
		t.Fatalf("outcome = %+v", out)
	}
	// The Service Request re-activation asked the SMF for ACTIVATING.
	if len(r.nsmf.upCnx) != 1 || r.nsmf.upCnx[0] != "ref-5:ACTIVATING" {
		t.Fatalf("SMF upCnx = %v, want [ref-5:ACTIVATING]", r.nsmf.upCnx)
	}
	// SUPI index now points at the NEW RAN-UE-NGAP-ID.
	idx, err := ReadSUPIIndex(ctx, r.st, u.SUPI)
	if err != nil {
		t.Fatalf("ReadSUPIIndex: %v", err)
	}
	if idx.RANUENGAPID != newRanID {
		t.Fatalf("SUPI index RAN-UE-NGAP-ID = %d, want %d", idx.RANUENGAPID, newRanID)
	}
	// Reachability supervision stopped (integrity-checked uplink).
	if r.loadUE(t, u.AMFUENGAPID).CMIdle {
		t.Fatalf("UE still CM-IDLE after the Service Request")
	}
}

// TestServiceRequestInitial_BadMACRejected — §5.6.1 validation: a
// Service Request failing the integrity check under the stored
// context is discarded.
func TestServiceRequestInitial_BadMACRejected(t *testing.T) {
	r := newRig(t)
	ctx := context.Background()
	u := securedRegisteredUE(t)
	r.seedUE(t, u)
	tmsiHex := fmt.Sprintf("%x", u.GUTITMSI)
	if err := WriteTMSIIndex(ctx, r.st, tmsiHex, UEIndex{AMFUENGAPID: u.AMFUENGAPID}); err != nil {
		t.Fatalf("seed TMSI index: %v", err)
	}
	sec := securityCtxFromUE(u)
	pdu := wrapUplinkForTest(t, sec, SHTIntegrityOnly, plainServiceRequest(u.GUTITMSI))
	pdu[3] ^= 0xFF // corrupt the MAC

	if _, err := r.d.DispatchServiceRequestInitial(ctx, tmsiHex, 4242, pdu); err == nil {
		t.Fatalf("bad-MAC Service Request accepted")
	}
	if len(r.nsmf.upCnx) != 0 {
		t.Fatalf("UP re-activation ran despite the failed integrity check")
	}
}

// TestServiceRequestInitial_StaleIndexRejected — a TMSI index entry
// whose UECtx no longer carries that GUTI (e.g. after a GUTI
// reallocation) resolves to not-found instead of hijacking the
// context.
func TestServiceRequestInitial_StaleIndexRejected(t *testing.T) {
	r := newRig(t)
	ctx := context.Background()
	u := securedRegisteredUE(t)
	r.seedUE(t, u)
	const staleTMSI = "cafebabe" // not the UE's GUTITMSI
	if err := WriteTMSIIndex(ctx, r.st, staleTMSI, UEIndex{AMFUENGAPID: u.AMFUENGAPID}); err != nil {
		t.Fatalf("seed TMSI index: %v", err)
	}
	_, err := r.d.DispatchServiceRequestInitial(ctx, staleTMSI, 4242, []byte{0x7e})
	if !errors.Is(err, state.ErrNotFound) {
		t.Fatalf("err = %v, want state.ErrNotFound", err)
	}
}

// TestResolveUEByTMSI_PendingGUTIValid — during an unconfirmed GUTI
// reallocation "the old and the new 5G-GUTI shall be considered as
// valid" (TS 24.501 §5.4.4.6 case b.1): the pending TMSI resolves.
func TestResolveUEByTMSI_PendingGUTIValid(t *testing.T) {
	r := newRig(t)
	ctx := context.Background()
	u := securedRegisteredUE(t)
	u.PendingGUTITMSI = []byte{0xca, 0xfe, 0xba, 0xbe}
	r.seedUE(t, u)
	pendingHex := fmt.Sprintf("%x", u.PendingGUTITMSI)
	if err := WriteTMSIIndex(ctx, r.st, pendingHex, UEIndex{AMFUENGAPID: u.AMFUENGAPID}); err != nil {
		t.Fatalf("seed TMSI index: %v", err)
	}
	got, err := ResolveUEByTMSI(ctx, r.st, pendingHex)
	if err != nil {
		t.Fatalf("ResolveUEByTMSI(pending): %v", err)
	}
	if got.AMFUENGAPID != u.AMFUENGAPID {
		t.Fatalf("resolved AMF-UE-NGAP-ID = %d, want %d", got.AMFUENGAPID, u.AMFUENGAPID)
	}
}

// TestServiceRequestInitial_BodyWithZeroID — the live-estate shape the
// fixtures masked. The persistent dispatcher's initial context is
// UECtx{State: Unknown}, so every live record's BODY carried
// amfUeNgapId=0 while the record KEY carried the real one; every unit
// fixture set the field by hand and hid it. First live SR rung:
// 2000/2000 failed "gmm: amfUeNgapID is zero" (SUT-11, root-caused).
// LoadUECtx now backfills the id from the key it fetched by.
func TestServiceRequestInitial_BodyWithZeroID(t *testing.T) {
	r := newRig(t)
	ctx := context.Background()
	u := securedRegisteredUE(t)
	realID := u.AMFUENGAPID
	u.AMFUENGAPID = 0 // what every live record actually held
	body, err := (Codec{}).Marshal(u)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	if err := r.st.PutRecord(ctx, "amf", "ue-ctx", RecordIDFor(realID),
		state.Record{Body: body, ContentType: "application/json"}); err != nil {
		t.Fatalf("seed ctx: %v", err)
	}
	tmsiHex := fmt.Sprintf("%x", u.GUTITMSI)
	if err := WriteTMSIIndex(ctx, r.st, tmsiHex, UEIndex{AMFUENGAPID: realID}); err != nil {
		t.Fatalf("seed TMSI index: %v", err)
	}
	got, err := ResolveUEByTMSI(ctx, r.st, tmsiHex)
	if err != nil {
		t.Fatalf("resolve: %v", err)
	}
	if got.AMFUENGAPID != realID {
		t.Fatalf("resolved AMFUENGAPID = %d, want %d (backfilled from the "+
			"record key). Zero here fails every idle-resume SERVICE "+
			"REQUEST on a live estate while passing every hand-seeded "+
			"fixture.", got.AMFUENGAPID, realID)
	}
}
