// Copyright (c) 2026 MakeMyTechnology. All rights reserved.

// configupdate.go — the generic UE configuration update procedure
// (TS 24.501 §5.4.4), network side, in its most spec-natural
// network-initiated shape: 5G-GUTI reallocation.
//
// The AMF sends a CONFIGURATION UPDATE COMMAND carrying a fresh
// 5G-GUTI with "acknowledgement requested" — "Acknowledgement shall be
// requested for all parameters except when only NITZ information is
// included" (§5.4.4.2) — and arms T3555. The old 5G-GUTI stays
// authoritative in the UECtx until the CONFIGURATION UPDATE COMPLETE
// arrives: "If a new 5G-GUTI was included in the CONFIGURATION UPDATE
// COMMAND message, the AMF shall consider the new 5G-GUTI as valid
// and the old 5G-GUTI as invalid" upon receipt of the COMPLETE
// (§5.4.4.4). T3555 expiry retransmits ×NASMaxRetransmit; on the
// fifth expiry the procedure is aborted and — because the command
// carried the 5G-GUTI IE — "the old and the new 5G-GUTI shall be
// considered as valid" (§5.4.4.6 cases a + b.1).
//
// Trigger surface: the AMF's admin/debug endpoint (nf/amf/admin.go),
// following the runtime log-management pattern — the reference
// codebase exposes SendConfigurationUpdateCommand as an operator
// action, not as a spec-driven autonomous trigger.
//
// Scope note (CM-IDLE): "This procedure ... can only be used when the
// UE ... is in 5GMM-CONNECTED mode. When the UE is in 5GMM-IDLE mode,
// the AMF may use the paging or notification procedure to initiate
// the generic UE configuration update procedure" (§5.4.4.1). This
// slice does not compose paging with a deferred CUC — a CM-IDLE UE is
// refused with an explicit error instead.
package gmm

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"log/slog"
	"time"

	gennas "github.com/makemytechnology/mmt-studio-core/codecs/gen/nas"
	"github.com/makemytechnology/mmt-studio-core/infra/timers"
	"github.com/makemytechnology/mmt-studio-core/platform/fsm"
	nasruntime "github.com/makemytechnology/nasgen/pkg/runtime"
)

// TimerT3555 — CONFIGURATION UPDATE COMMAND retransmit timer ID
// (TS 24.501 §10.2 Table 10.2.2).
const TimerT3555 = "T3555"

// cucCommandMsgType / cucCompleteMsgType — TS 24.501 Table 9.7.1
// (Configuration update command 0x54 / complete 0x55).
const (
	cucCommandMsgType  = 0x54
	cucCompleteMsgType = 0x55
)

// ErrUEInCMIdle is returned when a network-initiated procedure
// targets a UE in 5GMM-IDLE mode. Composing "page first, then send"
// is out of scope for this slice — see the package comment.
var ErrUEInCMIdle = errors.New("gmm: UE is in 5GMM-IDLE mode; network-initiated procedure requires 5GMM-CONNECTED (TS 24.501 §5.4.4.1)")

// buildConfigurationUpdateCommandGUTI renders a CONFIGURATION UPDATE
// COMMAND (Configuration Update Command, TS 24.501 §8.2.19 /
// Table 8.2.19.1.1) via the generated NAS codec (codecs/gen/nas,
// gennas.ConfigurationUpdateCommand.Encode). The message carries:
//
//	octet 1: EPD = 0x7E
//	octet 2: SHT = 0 (plain — wrapped in the security envelope)
//	octet 3: MT = 0x54
//	octet 4: Configuration update indication (type 1 TV, IEI 0xD):
//	         ACK bit set — "acknowledgement requested" (§5.4.4.2)
//	IE 0x77: 5G-GUTI (5GS mobile identity, TLV-E) — the new 5G-GUTI,
//	         built as the codec's MobileIdentity5GS (GUTI5G subtype,
//	         §9.11.3.4) from tmsi/plmn/regionID/setID/pointer.
func buildConfigurationUpdateCommandGUTI(tmsi, plmn []byte, regionID byte, setID uint16, pointer byte) ([]byte, error) {
	if len(tmsi) != 4 {
		return nil, fmt.Errorf("gmm: 5G-TMSI len=%d, want 4", len(tmsi))
	}
	plmnID, err := nasruntime.DecodePlmnBCD(plmn)
	if err != nil {
		return nil, fmt.Errorf("gmm: decode GUTI PLMN: %w", err)
	}
	guti := &nasruntime.GUTI5G{
		Plmn:        plmnID,
		AmfRegionId: regionID,
		AmfSetId:    setID,
		AmfPointer:  pointer,
		TMSI5G:      binary.BigEndian.Uint32(tmsi),
	}
	msg := &gennas.ConfigurationUpdateCommand{
		ConfigurationUpdateIndication: &gennas.ConfigurationUpdateIndication{ACK: 1},
		GUTI5G:                        guti,
	}
	return msg.Encode()
}

// DispatchGUTIReallocation initiates a GUTI-reallocating generic UE
// configuration update (TS 24.501 §5.4.4.2) for a REGISTERED,
// CM-CONNECTED UE identified by SUPI. It allocates a fresh 5G-TMSI,
// sends the CONFIGURATION UPDATE COMMAND (ack requested) and arms
// T3555. The old GUTI stays valid until COMPLETE (§5.4.4.4).
func (d *Dispatcher) DispatchGUTIReallocation(ctx context.Context, supi string) error {
	if supi == "" {
		return errors.New("gmm: supi is empty")
	}
	idx, err := ReadSUPIIndex(ctx, d.cfg.State, supi)
	if err != nil {
		return fmt.Errorf("gmm: resolve SUPI %q: %w", supi, err)
	}
	u, err := LoadUECtx(ctx, d.cfg.State, idx.AMFUENGAPID)
	if err != nil {
		return fmt.Errorf("gmm: load UE ctx: %w", err)
	}
	if u.State != UEStateRegistered {
		return fmt.Errorf("gmm: UE state=%s, want REGISTERED", u.State)
	}
	if u.CMIdle {
		return ErrUEInCMIdle
	}
	if u.CUCPending {
		return errors.New("gmm: a configuration update is already in flight")
	}

	// Allocate the new 5G-TMSI (same allocator as Registration Accept).
	tmsi := make([]byte, 4)
	if _, err := rand.Read(tmsi); err != nil {
		return fmt.Errorf("gmm: alloc TMSI: %w", err)
	}
	plain, err := buildConfigurationUpdateCommandGUTI(tmsi, d.cfg.GUTIPLMN, d.cfg.GUTIRegionID, d.cfg.GUTISetID, d.cfg.GUTIPointer)
	if err != nil {
		return fmt.Errorf("gmm: build CUC: %w", err)
	}

	sec := securityCtxFromUE(u)
	wire, err := WrapDownlinkSecure(sec, SHTIntegrityCiphered, plain)
	if err != nil {
		return fmt.Errorf("gmm: wrap CUC: %w", err)
	}

	// Persist the pending update + arm T3555 BEFORE the send: if the
	// send fails (association flapped), the T3555 retransmission
	// recovers; the reverse order could send a command the AMF then
	// forgot.
	ev := fsm.Event{
		Type: internalEventCUCSent,
		Data: map[string]any{
			"pendingGutiTmsi": tmsi,
			"cucRetxPlain":    plain,
			"dlCount":         uint32(sec.DLCount + 1),
		},
	}
	if _, err := d.pd.Dispatch(ctx, RecordIDFor(idx.AMFUENGAPID), ev); err != nil {
		return fmt.Errorf("gmm: persist CUC-pending: %w", err)
	}

	if d.downlink == nil {
		return errors.New("gmm: no downlink sender wired")
	}
	if err := d.downlink.SendDownlinkNAS(u.GNBGlobalIDHex, idx.AMFUENGAPID, u.RANUENGAPID, wire); err != nil {
		return fmt.Errorf("gmm: send CUC: %w", err)
	}
	slog.Default().Info("gmm: Configuration Update Command sent (GUTI reallocation)",
		"supi", supi, "amfUeNgapId", idx.AMFUENGAPID)
	return nil
}

// DispatchConfigurationUpdateComplete handles a security-wrapped
// CONFIGURATION UPDATE COMPLETE from a REGISTERED UE. TS 24.501
// §5.4.4.4: "Upon receipt of the CONFIGURATION UPDATE COMPLETE
// message, the AMF shall stop the timer T3555" and "the AMF shall
// consider the new 5G-GUTI as valid and the old 5G-GUTI as invalid".
func (d *Dispatcher) DispatchConfigurationUpdateComplete(ctx context.Context, amfUeNgapID, ranUeNgapID int64, securePDU []byte) (*Outcome, error) {
	if amfUeNgapID == 0 {
		return nil, errors.New("gmm: amfUeNgapID is zero")
	}
	rec, err := d.cfg.State.GetRecord(ctx, "amf", "ue-ctx", RecordIDFor(amfUeNgapID))
	if err != nil {
		return nil, fmt.Errorf("gmm: load UE ctx: %w", err)
	}
	u, err := decodeUECtx(rec.Body)
	if err != nil {
		return nil, fmt.Errorf("gmm: decode UE ctx: %w", err)
	}
	if u.State != UEStateRegistered {
		return nil, fmt.Errorf("gmm: UE state=%s, want REGISTERED", u.State)
	}
	if !u.CUCPending {
		return nil, errors.New("gmm: CONFIGURATION UPDATE COMPLETE with no update in flight")
	}
	sec := securityCtxFromUE(u)
	plain, err := UnwrapUplinkSecure(sec, securePDU)
	if err != nil {
		return nil, fmt.Errorf("gmm: unwrap ConfigurationUpdateComplete: %w", err)
	}
	if len(plain) < 3 || plain[0] != 0x7e || plain[2] != cucCompleteMsgType {
		return nil, fmt.Errorf("gmm: inner is not ConfigurationUpdateComplete (% x)", plain[:min3(len(plain), 6)])
	}

	ev := fsm.Event{
		Type: internalEventCUCComplete,
		Data: map[string]any{"ulCount": sec.ULCount},
	}
	if _, err := d.pd.Dispatch(ctx, RecordIDFor(amfUeNgapID), ev); err != nil {
		return nil, fmt.Errorf("gmm: persist CUC-complete: %w", err)
	}
	// Refresh the 5G-TMSI→UE index for the now-valid GUTI (best-effort
	// — the stale old-TMSI entry is neutralised by ResolveUEByTMSI's
	// validation against the authoritative UECtx).
	if len(u.PendingGUTITMSI) == 4 {
		if err := WriteTMSIIndex(ctx, d.cfg.State, fmt.Sprintf("%x", u.PendingGUTITMSI), UEIndex{
			AMFUENGAPID: amfUeNgapID, RANUENGAPID: u.RANUENGAPID,
		}); err != nil {
			slog.Default().Warn("gmm: CUC complete — TMSI index refresh failed (continuing)",
				"amfUeNgapId", amfUeNgapID, "err", err)
		}
	}
	slog.Default().Info("gmm: Configuration Update Complete — new 5G-GUTI now valid",
		"amfUeNgapId", amfUeNgapID, "supi", u.SUPI)
	return &Outcome{Kind: OutcomeNone, AMFUENGAPID: amfUeNgapID, RANUENGAPID: ranUeNgapID}, nil
}

// handleCUCSent persists the in-flight configuration update and arms
// T3555 (TS 24.501 §5.4.4.2). The old GUTITMSI is NOT touched — the
// pending 5G-TMSI lands in PendingGUTITMSI until COMPLETE (§5.4.4.4).
func (d *Dispatcher) handleCUCSent(u *UECtx, ev fsm.Event) fsm.Action {
	if u.State != UEStateRegistered {
		return fsm.Action{}
	}
	now := time.Now().UTC()
	next := *u
	next.CUCPending = true
	next.CUCRetransmits = 0
	next.PendingGUTITMSI = getBytes(ev.Data, "pendingGutiTmsi")
	next.CUCRetxPlain = getBytes(ev.Data, "cucRetxPlain")
	next.DLCount = getU32(ev.Data, "dlCount")
	next.LastEventAt = now
	ops := []fsm.TimerOp{{
		ID:     TimerT3555,
		After:  timers.T3555,
		OnFire: fsm.Event{Type: EventT3555Expired},
	}}
	return fsm.Action{Next: &next, Timers: ops}
}

// handleCUCComplete stops T3555 and promotes the pending 5G-GUTI:
// "the AMF shall consider the new 5G-GUTI as valid and the old
// 5G-GUTI as invalid" (TS 24.501 §5.4.4.4).
func (d *Dispatcher) handleCUCComplete(u *UECtx, ev fsm.Event) fsm.Action {
	if u.State != UEStateRegistered || !u.CUCPending {
		return fsm.Action{}
	}
	now := time.Now().UTC()
	next := *u
	next.GUTITMSI = append([]byte(nil), u.PendingGUTITMSI...)
	next.PendingGUTITMSI = nil
	next.CUCPending = false
	next.CUCRetransmits = 0
	next.CUCRetxPlain = nil
	if ul, ok := ev.Data["ulCount"]; ok {
		next.ULCount = toU32(ul)
	}
	next.LastEventAt = now
	return fsm.Action{
		Next:   &next,
		Timers: []fsm.TimerOp{{ID: TimerT3555, Cancel: true}},
	}
}

// handleT3555Expired drives the CUC retransmit loop (TS 24.501
// §5.4.4.6 case a): retransmit + restart T3555, repeated four times;
// "on the fifth expiry of timer T3555, the procedure shall be
// aborted. In addition, if the CONFIGURATION UPDATE COMMAND message
// includes the 5G-GUTI IE, the network shall behave as described in
// case b)-1)" — i.e. "the old and the new 5G-GUTI shall be considered
// as valid" (§5.4.4.6 case b.1): PendingGUTITMSI stays persisted
// alongside GUTITMSI. Each retransmission is re-wrapped under the
// then-current DL NAS COUNT (a NAS COUNT is never reused —
// TS 33.501 §6.4.3.1).
func (d *Dispatcher) handleT3555Expired(u *UECtx, _ fsm.Event) fsm.Action {
	if u.State != UEStateRegistered || !u.CUCPending {
		return fsm.Action{} // stale fire — UE acknowledged or is gone
	}
	now := time.Now().UTC()
	next := *u
	next.LastEventAt = now
	if int(u.CUCRetransmits) >= timers.NASMaxRetransmit {
		// Abort: keep both GUTIs valid (§5.4.4.6 cases a + b.1).
		next.CUCPending = false
		next.CUCRetransmits = 0
		next.CUCRetxPlain = nil
		return fsm.Action{Next: &next}
	}
	sec := securityCtxFromUE(u)
	wire, err := WrapDownlinkSecure(sec, SHTIntegrityCiphered, u.CUCRetxPlain)
	if err != nil {
		// Wrap is deterministic; a failure means corrupted persisted
		// state. Log, count the round, and let the next expiry retry.
		slog.Default().Warn("gmm: T3555 retransmit wrap failed",
			"amfUeNgapId", u.AMFUENGAPID, "err", err)
		wire = nil
	}
	next.CUCRetransmits++
	next.DLCount = sec.DLCount + 1
	ops := []fsm.TimerOp{{
		ID:     TimerT3555,
		After:  timers.T3555,
		OnFire: fsm.Event{Type: EventT3555Expired},
	}}
	act := fsm.Action{Next: &next, Timers: ops}
	if wire != nil {
		act.Reply = timerFollowUp{sendNAS: wire, ranUeNgapID: u.RANUENGAPID, gnbGlobalIDHex: u.GNBGlobalIDHex}
	}
	return act
}
