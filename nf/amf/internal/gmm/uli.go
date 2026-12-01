// Copyright (c) 2026 MakeMyTechnology. All rights reserved.

// uli.go — User Location Information persistence (TS 38.413
// §9.3.1.16, userLocationInformationNR choice: NR-CGI §9.3.1.7 +
// TAI §9.3.3.11). The NG-RAN reports the UE's serving cell on every
// UE-associated uplink that defines the IE — InitialUEMessage
// (§9.2.5.1), UplinkNASTransport (§9.2.5.3), Path Switch Request
// (§9.2.3.21) and Handover Notify (§9.2.3.7) — and the AMF persists
// the latest value on the UECtx so location consumers (Namf_Location
// → TS 29.572 §6.1.6.2.2 InputData ncgi) see cell granularity, not
// just the serving gNB.
//
// The update is a plain field refresh under the per-entity lock; a
// record that does not exist yet (State UNKNOWN — the fsm Initial) is
// left untouched, so a stray ULI for an unknown UE never materialises
// a context.
package gmm

import (
	"context"
	"errors"
	"time"

	"github.com/makemytechnology/mmt-studio-core/platform/fsm"
)

// ULIParams is the decoded NR user-location tuple the NGAP layer
// hands over (TS 38.413 §9.3.1.16 userLocationInformationNR).
type ULIParams struct {
	// NRCellIDHex — the 36-bit NR Cell Identity as 9 lowercase hex
	// chars, the TS 29.571 NrCellId string shape.
	NRCellIDHex string
	// NRCGIPLMN — the NR-CGI's 3-octet BCD PLMN (TS 38.413 §9.3.1.7).
	NRCGIPLMN []byte
	// TAIPLMN + TAC — the TAI (TS 38.413 §9.3.3.11).
	TAIPLMN []byte
	TAC     []byte
}

// Empty reports whether no usable location was decoded.
func (p ULIParams) Empty() bool {
	return p.NRCellIDHex == "" && len(p.TAC) == 0
}

// FieldULI carries a ULIParams inside event data (see handler.go for
// the field-key convention).
const FieldULI = "uli"

// DispatchULIUpdate persists the latest reported user location on the
// UE context. Best-effort from the callers' perspective: a failed
// update never blocks the NAS procedure the ULI rode in on.
func (d *Dispatcher) DispatchULIUpdate(ctx context.Context, amfUeNgapID int64, uli ULIParams) error {
	if amfUeNgapID == 0 {
		return errors.New("gmm: amfUeNgapID is zero")
	}
	if uli.Empty() {
		return nil
	}
	_, err := d.pd.Dispatch(ctx, RecordIDFor(amfUeNgapID), fsm.Event{
		Type: internalEventULIUpdate,
		Data: map[string]any{FieldULI: uli},
	})
	return err
}

// handleULIUpdate refreshes the persisted location fields. A record
// still at the fsm Initial (UNKNOWN) is not materialised, and a
// tombstoned/deregistered UE cannot reach here (the record is gone —
// the dispatch errors upstream).
func (d *Dispatcher) handleULIUpdate(u *UECtx, ev fsm.Event) fsm.Action {
	if u.State == UEStateUnknown {
		return fsm.Action{}
	}
	uli := getULI(ev.Data, FieldULI)
	if uli.Empty() {
		return fsm.Action{}
	}
	next := *u
	applyULI(&next, uli)
	return fsm.Action{Next: &next}
}

// applyULI copies the decoded fields onto the context — shared by the
// dedicated update event and the initial-registration handler (the
// InitialUEMessage carries the ULI alongside the NAS Registration
// Request, so no extra round-trip is spent there).
func applyULI(u *UECtx, uli ULIParams) {
	u.NRCellIDHex = uli.NRCellIDHex
	u.NRCGIPLMN = append([]byte(nil), uli.NRCGIPLMN...)
	u.TAIPLMN = append([]byte(nil), uli.TAIPLMN...)
	u.TAC = append([]byte(nil), uli.TAC...)
	u.ULIUpdatedAt = time.Now().UTC()
}

func getULI(m map[string]any, k string) ULIParams {
	if v, ok := m[k]; ok {
		if p, ok := v.(ULIParams); ok {
			return p
		}
	}
	return ULIParams{}
}
