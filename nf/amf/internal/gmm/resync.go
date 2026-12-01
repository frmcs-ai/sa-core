// Copyright (c) 2026 MakeMyTechnology. All rights reserved.

// resync.go — network-side handling of the NAS AUTHENTICATION FAILURE
// (TS 24.501 §5.4.1.3.6 / §5.4.1.3.7), completing the 5G-AKA SQN
// re-synchronisation flow (call-flows scenario 4):
//
//	AMF → UE     AUTHENTICATION REQUEST (RAND, AUTN)      — T3560 armed
//	UE → AMF     AUTHENTICATION FAILURE (cause #21, AUTS) — SQN out of range
//	AMF → AUSF   POST /ue-authentications + resynchronizationInfo{RAND, AUTS}
//	AUSF → UDM   forward; UDM verifies MAC-S, recovers SQN_MS, re-mints
//	AMF → UE     fresh AUTHENTICATION REQUEST             — T3560 re-armed
//
// §5.4.1.3.7 item f: "Upon the first receipt of an AUTHENTICATION
// FAILURE message from the UE with the 5GMM cause #21 'synch
// failure', the network shall use the returned AUTS parameter from
// the authentication failure parameter IE ... to re-synchronise. The
// re-synchronisation procedure requires the AMF to delete all unused
// authentication vectors for that SUPI and obtain new vectors from
// the UDM/AUSF. When re-synchronisation is complete, the network
// shall initiate the 5G AKA based primary authentication and key
// agreement procedure." This AMF holds exactly one in-flight vector
// (in the UECtx); persisting the fresh one IS the deletion.
//
// The recovery is bounded to ONE resync round: "Upon receipt of two
// consecutive AUTHENTICATION FAILURE messages from the UE with 5GMM
// cause #21 'synch failure', the network may terminate the 5G AKA
// based primary authentication and key agreement procedure by
// sending an AUTHENTICATION REJECT message" (§5.4.1.3.7 NOTE 4) —
// the persisted ResyncAttempted flag survives failover, so the bound
// holds across replicas. Every other failure cause also terminates
// with AUTHENTICATION REJECT (§5.4.1.3.5; the §5.4.1.3.7 items c/d
// "may also terminate" alternative — the GUTI re-identification
// branch is not built).
package gmm

import (
	"context"
	"errors"
	"fmt"
	"log/slog"

	gennas "github.com/makemytechnology/mmt-studio-core/codecs/gen/nas"
	"github.com/makemytechnology/mmt-studio-core/platform/fsm"
)

// AuthRejectNo5GMMCause is an internal persistence sentinel, never a wire
// value. AUTHENTICATION REJECT has no 5GMM Cause IE (TS 24.501 §8.2.5;
// TS 29.524 V19.0.0 §4.2.2.2 NOTE 2).
const AuthRejectNo5GMMCause uint8 = 0

// Cause5GMMSynchFailure — TS 24.501 §9.11.3.2 cause #21 "synch
// failure" (SQN out of range; AUTS accompanies it, §5.4.1.3.6 item d).
const Cause5GMMSynchFailure uint8 = 21

// Cause5GMMNgKSIAlreadyInUse — TS 24.501 Table 9.11.3.2.1, cause #71:
// the UE already holds a security context under the ngKSI the AMF
// selected for the challenge.
const Cause5GMMNgKSIAlreadyInUse uint8 = 71

// buildAuthenticationReject renders TS 24.501 §8.2.5 via the generated
// NAS codec (codecs/gen/nas, gennas.AuthenticationReject) — plain
// header only (EPD 0x7E ‖ SHT=0 ‖ MT 0x58). The message has no
// mandatory IEs beyond the header; the only optional IE is the EAP
// message, which is left absent (nil) because it is not used on the
// 5G-AKA path.
func buildAuthenticationReject() ([]byte, error) {
	msg := &gennas.AuthenticationReject{}
	return msg.Encode()
}

// DispatchAuthenticationFailure is invoked by the NGAP
// UplinkNASTransport handler when a plain AUTHENTICATION FAILURE
// (TS 24.501 §8.2.4) arrives for a UE in AUTH-PENDING. cause5gmm is
// the 5GMM cause IE; auts the Authentication failure parameter
// (14-byte AUTS, present with cause #21).
//
// Outcomes:
//   - cause #21, first time, AUTS present → re-request a vector from
//     the AUSF with resynchronizationInfo and re-run the challenge
//     (fresh AUTHENTICATION REQUEST under a re-armed T3560).
//   - cause #21 again / AUTS missing / AUSF resync fails / any other
//     cause → AUTHENTICATION REJECT and the registration is
//     terminated (§5.4.1.3.5, §5.4.1.3.7 NOTE 4).
func (d *Dispatcher) DispatchAuthenticationFailure(
	ctx context.Context,
	amfUeNgapID, ranUeNgapID int64,
	cause5gmm uint8,
	auts []byte,
) (*Outcome, error) {
	if amfUeNgapID == 0 {
		return nil, errors.New("gmm: amfUeNgapID is zero")
	}
	u, err := LoadUECtx(ctx, d.cfg.State, amfUeNgapID)
	if err != nil {
		return nil, fmt.Errorf("gmm: load UE ctx: %w", err)
	}
	if u.State != UEStateAuthPending {
		return nil, fmt.Errorf("gmm: AUTHENTICATION FAILURE in state %s — no challenge in flight", u.State)
	}

	log := slog.Default()
	if cause5gmm == Cause5GMMNgKSIAlreadyInUse {
		return d.retryWithNewKSI(ctx, u, amfUeNgapID, ranUeNgapID, cause5gmm)
	}
	if cause5gmm != Cause5GMMSynchFailure {
		// §5.4.1.3.7 items c/d/e: the network MAY terminate the
		// procedure — this AMF does, with AUTHENTICATION REJECT.
		log.Warn("gmm: authentication failure — terminating with AUTHENTICATION REJECT",
			"amfUeNgapId", amfUeNgapID, "cause5gmm", cause5gmm)
		return d.authReject(ctx, amfUeNgapID, ranUeNgapID, cause5gmm)
	}
	if u.ResyncAttempted {
		// Second consecutive synch failure (§5.4.1.3.7 NOTE 4).
		log.Warn("gmm: second consecutive synch failure — AUTHENTICATION REJECT",
			"amfUeNgapId", amfUeNgapID)
		return d.authReject(ctx, amfUeNgapID, ranUeNgapID, cause5gmm)
	}
	if len(auts) != 14 {
		log.Warn("gmm: synch failure without a valid AUTS — AUTHENTICATION REJECT",
			"amfUeNgapId", amfUeNgapID, "autsLen", len(auts))
		return d.authReject(ctx, amfUeNgapID, ranUeNgapID, cause5gmm)
	}
	if len(u.RAND) != 16 {
		return nil, fmt.Errorf("gmm: no RAND persisted for the failed challenge")
	}

	// Re-request vectors with the resync token (§5.4.1.3.7 item f —
	// "obtain new vectors from the UDM/AUSF"; TS 29.509 §6.1.6.2.2
	// resynchronizationInfo carries {RAND, AUTS}).
	supiOrSuci, err := deriveSupiOrSuci(u.MobileIdentityKind, u.MobileIdentityHex)
	if err != nil {
		log.Warn("gmm: resync — cannot derive supiOrSuci; AUTHENTICATION REJECT",
			"amfUeNgapId", amfUeNgapID, "err", err)
		return d.authReject(ctx, amfUeNgapID, ranUeNgapID, cause5gmm)
	}
	vec, err := d.cfg.Nausf.AuthenticateResync(ctx, supiOrSuci, d.cfg.ServingNetworkName, u.RAND, auts)
	if err != nil {
		// A refused resync (e.g. the UDM's MAC-S check failed — the
		// AUTS did not come from the genuine USIM) terminates the
		// procedure.
		log.Warn("gmm: AUSF resync failed — AUTHENTICATION REJECT",
			"amfUeNgapId", amfUeNgapID, "err", err)
		return d.authReject(ctx, amfUeNgapID, ranUeNgapID, cause5gmm)
	}

	// "When re-synchronisation is complete, the network shall initiate
	// the 5G AKA based primary authentication and key agreement
	// procedure" (§5.4.1.3.7 item f): fresh AUTHENTICATION REQUEST,
	// T3560 re-armed, ResyncAttempted pinned so a second synch failure
	// rejects.
	ngKSI := u.NgKSI // the re-synchronised run keeps the selected KSI
	authReq, err := d.cfg.NASCodec.EncodeAuthenticationRequest(ngKSI, d.cfg.ABBA, vec.RAND, vec.AUTN)
	if err != nil {
		return nil, fmt.Errorf("gmm: encode resync AuthRequest: %w", err)
	}
	ev := fsm.Event{
		Type: internalEventAuthResync,
		Data: map[string]any{
			"authCtxId":   vec.AuthCtxID,
			"rand":        vec.RAND,
			"autn":        vec.AUTN,
			"hxresStar":   vec.HxresStar,
			"ranUeNgapId": ranUeNgapID,
			"resync":      true,
		},
	}
	if _, err := d.pd.Dispatch(ctx, RecordIDFor(amfUeNgapID), ev); err != nil {
		return nil, fmt.Errorf("gmm: persist resync vector: %w", err)
	}
	log.Info("gmm: SQN re-synchronised — fresh authentication challenge issued",
		"amfUeNgapId", amfUeNgapID)
	return &Outcome{
		Kind:        OutcomeAuthRequest,
		AMFUENGAPID: amfUeNgapID,
		RANUENGAPID: ranUeNgapID,
		NASPDU:      authReq,
	}, nil
}

// retryWithNewKSI answers AUTHENTICATION FAILURE #71 "ngKSI already in
// use" (TS 24.501 §5.4.1.3.7 item d): the AMF selects a different
// ngKSI and re-issues the AUTHENTICATION REQUEST for the same vector
// under a re-armed T3560. One retry — a second #71 terminates the
// procedure with AUTHENTICATION REJECT.
func (d *Dispatcher) retryWithNewKSI(ctx context.Context, u *UECtx, amfUeNgapID, ranUeNgapID int64, cause uint8) (*Outcome, error) {
	log := slog.Default()
	if u.KSIRetried || len(u.RAND) != 16 || len(u.AUTN) != 16 {
		log.Warn("gmm: ngKSI collision twice / no vector in flight — AUTHENTICATION REJECT",
			"amfUeNgapId", amfUeNgapID, "ngKsi", u.NgKSI)
		return d.authReject(ctx, amfUeNgapID, ranUeNgapID, cause)
	}
	// Skip both the UE's reported KSI and the one it just refused.
	ksi := selectNgKSI(u.UENgKSI, u.NgKSI)
	if ksi == u.NgKSI {
		ksi = selectNgKSI(u.UENgKSI, ksi)
	}
	authReq, err := d.cfg.NASCodec.EncodeAuthenticationRequest(ksi, d.cfg.ABBA, u.RAND, u.AUTN)
	if err != nil {
		return nil, fmt.Errorf("gmm: encode ngKSI-retry AuthRequest: %w", err)
	}
	ev := fsm.Event{
		Type: internalEventAuthResync,
		Data: map[string]any{
			"authCtxId":   u.AuthCtxID,
			"rand":        u.RAND,
			"autn":        u.AUTN,
			"hxresStar":   u.HxresStar,
			"ranUeNgapId": ranUeNgapID,
			FieldNgKSI:    ksi,
			FieldKSIRetry: true,
		},
	}
	if _, err := d.pd.Dispatch(ctx, RecordIDFor(amfUeNgapID), ev); err != nil {
		return nil, fmt.Errorf("gmm: persist ngKSI retry: %w", err)
	}
	log.Info("gmm: ngKSI already in use at the UE — challenge re-issued under a new ngKSI",
		"amfUeNgapId", amfUeNgapID, "refusedNgKsi", u.NgKSI, "ngKsi", ksi)
	return &Outcome{
		Kind:        OutcomeAuthRequest,
		AMFUENGAPID: amfUeNgapID,
		RANUENGAPID: ranUeNgapID,
		NASPDU:      authReq,
	}, nil
}

// authReject terminates the in-flight authentication with a plain
// AUTHENTICATION REJECT (TS 24.501 §5.4.1.3.5 — "the network should
// terminate the 5G AKA based primary authentication and key agreement
// procedure by sending an AUTHENTICATION REJECT message"). The UECtx
// lands in the terminal REGISTRATION-REJECTED state (T3560 cancelled);
// the UE-reported failure cause is recorded for post-mortem audit.
func (d *Dispatcher) authReject(ctx context.Context, amfUeNgapID, ranUeNgapID int64, ueCause uint8) (*Outcome, error) {
	ev := fsm.Event{
		Type: internalEventForceReject,
		Data: map[string]any{
			"cause":       ueCause,
			"ranUeNgapId": ranUeNgapID,
		},
	}
	if _, err := d.pd.Dispatch(ctx, RecordIDFor(amfUeNgapID), ev); err != nil {
		return nil, fmt.Errorf("gmm: persist auth reject: %w", err)
	}
	nas, err := buildAuthenticationReject()
	if err != nil {
		return nil, fmt.Errorf("gmm: encode AUTHENTICATION REJECT: %w", err)
	}
	return &Outcome{
		Kind:        OutcomeAuthReject,
		AMFUENGAPID: amfUeNgapID,
		RANUENGAPID: ranUeNgapID,
		NASPDU:      nas,
	}, nil
}

// handleAuthResync persists the re-minted vector after a successful
// SQN re-synchronisation — identical shape to handleStoreAuthVector
// (which already carries ResyncAttempted through via the "resync"
// event flag); split out only to guard the source state: the resync
// path re-enters AUTH-PENDING from AUTH-PENDING, not from
// REGISTRATION-INITIATED.
func (d *Dispatcher) handleAuthResync(u *UECtx, ev fsm.Event) fsm.Action {
	if u.State != UEStateAuthPending {
		return fsm.Action{} // stale — the challenge is gone
	}
	return d.handleStoreAuthVector(u, ev)
}
