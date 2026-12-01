// Copyright (c) 2026 MakeMyTechnology. All rights reserved.

// uli_test.go — persistence of the NGAP User Location Information
// (TS 38.413 §9.3.1.16) on the UECtx: the dedicated update event, the
// initial-registration fold-in, and the carry across the rebuilding
// handlers.
package gmm

import (
	"bytes"
	"testing"

	"github.com/makemytechnology/mmt-studio-core/platform/fsm"
)

func testULI() ULIParams {
	return ULIParams{
		NRCellIDHex: "0012d6870",
		NRCGIPLMN:   []byte{0x00, 0xF1, 0x10},
		TAIPLMN:     []byte{0x00, 0xF1, 0x10},
		TAC:         []byte{0x00, 0x00, 0x01},
	}
}

// TestULIUpdate_PersistsLocation — the update event refreshes the
// location fields on an existing context.
func TestULIUpdate_PersistsLocation(t *testing.T) {
	d := timerTestDispatcher()
	act := d.handle(registeredUE(), fsm.Event{
		Type: internalEventULIUpdate,
		Data: map[string]any{FieldULI: testULI()},
	})
	next, ok := act.Next.(*UECtx)
	if !ok {
		t.Fatalf("Next is %T, want *UECtx", act.Next)
	}
	if next.NRCellIDHex != "0012d6870" ||
		!bytes.Equal(next.NRCGIPLMN, []byte{0x00, 0xF1, 0x10}) ||
		!bytes.Equal(next.TAC, []byte{0x00, 0x00, 0x01}) {
		t.Fatalf("location not persisted: %+v", next)
	}
	if next.ULIUpdatedAt.IsZero() {
		t.Fatalf("ULIUpdatedAt not stamped")
	}
}

// TestULIUpdate_UnknownUENotMaterialised — a stray ULI for a
// non-existent record must not create one.
func TestULIUpdate_UnknownUENotMaterialised(t *testing.T) {
	d := timerTestDispatcher()
	act := d.handle(&UECtx{State: UEStateUnknown}, fsm.Event{
		Type: internalEventULIUpdate,
		Data: map[string]any{FieldULI: testULI()},
	})
	if act.Next != nil {
		t.Fatalf("UNKNOWN-state record materialised by a ULI update")
	}
}

// TestInitialRegistration_CarriesULIAndAccessType — the
// InitialUEMessage's ULI and the non-3GPP marker land on the fresh
// context and survive the field-rebuilding auth handlers.
func TestInitialRegistration_CarriesULIAndAccessType(t *testing.T) {
	d := timerTestDispatcher()
	act := d.handle(&UECtx{AMFUENGAPID: 42}, fsm.Event{
		Type: EventInitialRegistration,
		Data: map[string]any{
			FieldRegistrationTypeRaw: uint8(1),
			FieldRANUENGAPID:         int64(7),
			FieldGNBGlobalIDHex:      "002a",
			FieldMobileIdentityKind:  "SUCI",
			FieldMobileIdentityHex:   "01",
			FieldULI:                 testULI(),
			FieldNonThreeGPP:         true,
		},
	})
	next, ok := act.Next.(*UECtx)
	if !ok {
		t.Fatalf("Next is %T, want *UECtx", act.Next)
	}
	if next.NRCellIDHex != "0012d6870" || !next.NonThreeGPPAccess {
		t.Fatalf("ULI/access not folded in: %+v", next)
	}

	// The auth-vector handler rebuilds the context field-by-field —
	// the location + access marker must carry over.
	act2 := d.handle(next, fsm.Event{
		Type: internalEventStoreAuthVector,
		Data: map[string]any{"ranUeNgapId": int64(7), "authCtxId": "ctx-1"},
	})
	after, ok := act2.Next.(*UECtx)
	if !ok {
		t.Fatalf("Next is %T, want *UECtx", act2.Next)
	}
	if after.NRCellIDHex != "0012d6870" || !after.NonThreeGPPAccess ||
		!bytes.Equal(after.TAC, []byte{0x00, 0x00, 0x01}) {
		t.Fatalf("location/access lost across handleStoreAuthVector: %+v", after)
	}
}
