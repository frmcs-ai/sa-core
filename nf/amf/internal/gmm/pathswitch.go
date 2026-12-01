// Copyright (c) 2026 MakeMyTechnology. All rights reserved.

// pathswitch.go — the 5GMM side of the Xn-based inter-gNB path switch
// (TS 38.413 §8.4.4, TS 23.502 §4.9.1.2). The UE moved gNB→gNB over
// Xn without AMF involvement; the TARGET gNB then sends a PATH SWITCH
// REQUEST to (a) re-establish the UE-associated N2 connection and
// (b) switch each PDU session's DL NG-U termination point to itself.
//
// Contrast with the N2 handover (handover.go): there is no
// preparation/execution phase machine and no guard timer — the
// procedure is a single request/response pair answered in-handler
// (TS 38.413 §8.4.4 defines no AMF-side supervision timer; the
// NG-RAN node supervises its own side). The only persisted transition
// is the serving-gNB switch itself, written BEFORE the SMF updates
// and the PATH SWITCH REQUEST ACKNOWLEDGE (persist-before-send), so a
// pod that dies mid-procedure leaves a UECtx already pointing at the
// target — exactly where the UE really is.
//
// Security: per TS 33.501 §6.9.2.3.3 the AMF "shall increase its
// locally kept NCC value by one and compute a fresh NH" and deliver
// the {NH, NCC} pair to the target gNB in the PATH SWITCH REQUEST
// ACKNOWLEDGE Security Context IE (TS 38.413 §9.3.1.88) — the same
// chain the N2 handover advances (nextNHChain, §A.10).
package gmm

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"time"

	"github.com/makemytechnology/mmt-studio-core/platform/fsm"
)

// PSSwitchSession is one PDU session from the PATH SWITCH REQUEST's
// PDU Session Resource To Be Switched in Downlink List (TS 38.413
// §9.2.3.8). N2SmInfo is the target's §9.3.4.8 Path Switch Request
// Transfer re-encoded by the NGAP layer as a §9.3.4.2 Setup Response
// Transfer — the N2 SM shape this repo's SMF accepts (same conversion
// pattern as the N2 handover's ack transfer). nil = the conversion
// failed and the session cannot be switched.
type PSSwitchSession struct {
	PDUSessionID int
	N2SmInfo     []byte
}

// PathSwitchResult is what the NGAP layer needs to answer the target:
// the fresh {NH, NCC} pair for the Security Context IE, the persisted
// NSSF answer for the mandatory Allowed NSSAI IE, and the per-session
// outcome split (Switched → PDU Session Resource Switched List,
// Released → PDU Session Resource Released List / a FAILURE when
// nothing switched, TS 38.413 §8.4.4.2 / §8.4.4.3).
type PathSwitchResult struct {
	NCC              uint8
	NH               []byte
	AllowedNssaiJSON string
	Switched         []int
	Released         []int
}

// psSwitchReply is the fsm.Action.Reply payload handlePathSwitch
// emits so DispatchPathSwitchRequest gets the derived security
// material without re-reading UDSF.
type psSwitchReply struct {
	ncc         uint8
	nh          []byte
	allowedJSON string
}

// ErrNoPathSwitch is returned when the UE cannot be path-switched in
// its current state (racing state change between load and persist).
var ErrNoPathSwitch = errors.New("gmm: UE not in a path-switchable state")

// DispatchPathSwitchRequest validates and executes a PATH SWITCH
// REQUEST (TS 38.413 §8.4.4.2): the UE must be REGISTERED with no N2
// handover in flight (the two mobility procedures are mutually
// exclusive per UE), and the claimed source AMF-UE-NGAP-ID must
// resolve to a UE context. On success the serving-gNB switch + the
// advanced {NH, NCC} chain are persisted BEFORE the SMF DL-tunnel
// updates run and before the caller answers the target
// (persist-before-send); the per-session SMF updates
// (Nsmf_PDUSession_UpdateSMContext with the converted §9.3.4.2
// transfer — TS 23.502 §4.9.1.2.2 step 2) run after the persist,
// outside the per-entity lock, same posture as
// updateSMContextsAfterHandover.
func (d *Dispatcher) DispatchPathSwitchRequest(
	ctx context.Context,
	amfUeNgapID, newRanUeNgapID int64,
	targetGnbIDHex string,
	sessions []PSSwitchSession,
) (*PathSwitchResult, error) {
	if amfUeNgapID == 0 {
		return nil, errors.New("gmm: amfUeNgapID is zero")
	}
	if newRanUeNgapID == 0 {
		return nil, errors.New("gmm: new RAN-UE-NGAP-ID is zero")
	}
	if len(sessions) == 0 {
		return nil, errors.New("gmm: PATH SWITCH REQUEST with no PDU sessions")
	}
	u, err := LoadUECtx(ctx, d.cfg.State, amfUeNgapID)
	if err != nil {
		return nil, fmt.Errorf("gmm: load UE ctx: %w", err)
	}
	if u.State != UEStateRegistered {
		return nil, fmt.Errorf("gmm: UE state=%s, want REGISTERED", u.State)
	}
	if u.HandoverPhase != HOPhaseNone {
		// An N2 handover owns the UE's mobility right now.
		return nil, fmt.Errorf("gmm: path switch refused — N2 handover in flight (phase=%s)", u.HandoverPhase)
	}
	if len(u.KAMF) != 32 {
		return nil, errors.New("gmm: UE has no KAMF — cannot build the Security Context IE")
	}

	// Persist the switch + NH-chain advance BEFORE any I/O.
	ev := fsm.Event{
		Type: internalEventPathSwitch,
		Data: map[string]any{
			"targetGnbIdHex": targetGnbIDHex,
			"newRanUeNgapId": newRanUeNgapID,
		},
	}
	reply, err := d.pd.Dispatch(ctx, RecordIDFor(amfUeNgapID), ev)
	if err != nil {
		return nil, fmt.Errorf("gmm: persist path switch: %w", err)
	}
	pr, ok := reply.(psSwitchReply)
	if !ok {
		return nil, ErrNoPathSwitch // handler no-op'd (racing state change)
	}

	// SMF DL-tunnel updates (TS 23.502 §4.9.1.2.2 step 2 — the SMF
	// installs the target gNB's DL endpoint on the UPF). After the
	// persist, outside the per-entity lock. Per-session best-effort;
	// the caller turns "nothing switched" into a PATH SWITCH REQUEST
	// FAILURE (TS 38.413 §8.4.4.3).
	res := &PathSwitchResult{
		NCC:              pr.ncc,
		NH:               pr.nh,
		AllowedNssaiJSON: pr.allowedJSON,
	}
	log := slog.Default()
	for _, s := range sessions {
		ref := u.SMContextRef(s.PDUSessionID)
		switch {
		case ref == "":
			log.Warn("gmm: path switch — PDU session has no SM context ref",
				"amfUeNgapId", amfUeNgapID, "pduSessionId", s.PDUSessionID)
			res.Released = append(res.Released, s.PDUSessionID)
		case len(s.N2SmInfo) == 0:
			log.Warn("gmm: path switch — transfer conversion failed; session not switched",
				"amfUeNgapId", amfUeNgapID, "pduSessionId", s.PDUSessionID)
			res.Released = append(res.Released, s.PDUSessionID)
		case d.cfg.Nsmf == nil:
			// Honest simplification, same posture as the N2 handover:
			// without an SMF wired the N3 switch cannot run, but the
			// mobility fact stands — the session is acknowledged as
			// switched and the DL tunnel stays stale until the next SM
			// interaction (logged for the operator).
			log.Warn("gmm: path switch — Nsmf not wired, N3 switch skipped",
				"amfUeNgapId", amfUeNgapID, "pduSessionId", s.PDUSessionID)
			res.Switched = append(res.Switched, s.PDUSessionID)
		default:
			if err := d.cfg.Nsmf.UpdateSMContextN2(ctx, ref, s.N2SmInfo); err != nil {
				log.Warn("gmm: path switch — SMF UpdateSMContext failed",
					"amfUeNgapId", amfUeNgapID, "pduSessionId", s.PDUSessionID, "err", err)
				res.Released = append(res.Released, s.PDUSessionID)
				continue
			}
			log.Info("gmm: path switch — SMF notified of target DL tunnel",
				"amfUeNgapId", amfUeNgapID, "pduSessionId", s.PDUSessionID, "smContextRef", ref)
			res.Switched = append(res.Switched, s.PDUSessionID)
		}
	}

	// Refresh the SUPI index so SBI-side downlinks address the new
	// RAN-UE-NGAP-ID (same follow-up as DispatchHandoverNotify).
	if u.SUPI != "" {
		if err := WriteSUPIIndex(ctx, d.cfg.State, u.SUPI, UEIndex{
			AMFUENGAPID: amfUeNgapID, RANUENGAPID: newRanUeNgapID,
			GNBGlobalIDHex: targetGnbIDHex, // the UE now lives on the target
		}); err != nil {
			log.Warn("gmm: path switch — SUPI index refresh failed (continuing)",
				"supi", u.SUPI, "err", err)
		}
	}
	return res, nil
}

// handlePathSwitch is the pure fsm handler: flip the UECtx to the
// target gNB (new serving RAN-UE-NGAP-ID), advance the {NH, NCC}
// chain (TS 33.501 §6.9.2.3.3 / §A.10 — same derivation the N2
// handover uses), and stop any MT-reachability supervision — "upon
// reception of the PATH SWITCH REQUEST message the AMF shall
// deactivate MT communication handling if already activated"
// (TS 38.413 §8.4.4.2): the UE demonstrably has a live connection, so
// paging/reachability timers stop, mirroring handleAdvanceCounters.
func (d *Dispatcher) handlePathSwitch(u *UECtx, ev fsm.Event) fsm.Action {
	if u.State != UEStateRegistered || u.HandoverPhase != HOPhaseNone {
		return fsm.Action{} // stale trigger — racing state change
	}
	ncc, nh, err := nextNHChain(u)
	if err != nil {
		slog.Default().Warn("gmm: path switch — NH chain derivation failed",
			"amfUeNgapId", u.AMFUENGAPID, "err", err)
		return fsm.Action{}
	}
	now := time.Now().UTC()
	next := *u
	next.GNBGlobalIDHex = getStr(ev.Data, "targetGnbIdHex")
	next.RANUENGAPID = getI64(ev.Data, "newRanUeNgapId")
	next.NCC = ncc
	next.NH = nh
	next.LastEventAt = now
	return fsm.Action{
		Next:   &next,
		Timers: reachabilityStops(u, &next),
		Reply: psSwitchReply{
			ncc:         ncc,
			nh:          nh,
			allowedJSON: u.AllowedNssaiJSON,
		},
	}
}
