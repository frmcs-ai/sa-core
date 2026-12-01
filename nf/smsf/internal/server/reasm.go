// Copyright (c) 2026 MakeMyTechnology. All rights reserved.

// reasm.go — MO reassembly of concatenated short messages
// (TS 23.040 §9.2.3.24.1 / §9.2.3.24.8). Each uplink segment is an
// ordinary MO short message at the CP/RP layers (TS 24.011 §8.1/§8.2
// — the transport is per-segment, so every RP-DATA is CP-ACKed and
// RP-ACKed individually) whose TP-UD carries a concatenation UDH; the
// SMSF collects the segments in a UDSF record and writes ONE
// reassembled sms-log entry when the last part arrives.
//
// The record is keyed {SUPI, TP-DA, reference-size, reference} — per
// TS 23.040 §9.2.3.24.1 the reference number "together with the
// originating address … allows the receiving entity to discriminate
// between concatenated short messages"; the SUPI is the MO
// originator, and the destination address further separates parallel
// sends. All state lives in UDSF, so any replica can accept any
// segment and a pod death mid-reassembly loses nothing. Concurrent
// same-key writes would be last-writer-wins, but the UE's lock-step
// CP transport (one CP-DATA outstanding per transaction, TS 24.011
// §5.3.2.2) serialises a UE's segments in practice.
package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/makemytechnology/mmt-studio-core/nf/smsf/internal/nassms"
	"github.com/makemytechnology/mmt-studio-core/platform/config"
	"github.com/makemytechnology/mmt-studio-core/platform/state"
)

// storageReasm is the UDSF storage holding in-progress reassemblies.
const storageReasm = "sms-reassembly"

// reassemblyTTL bounds how long an incomplete reassembly is retained
// before the UDSF record ages out — an operational choice (10 min;
// TS 23.040 leaves the receiving entity's discard policy open), sized
// so an abandoned reference cannot pin storage while comfortably
// outlasting the per-segment CP/RP supervision window.
var reassemblyTTL = config.OperatorDuration("SMSF_REASSEMBLY_TTL")

// reasmSegment is one collected segment of a concatenated MO message.
type reasmSegment struct {
	Text        string `json:"text"`
	SmsRecordID string `json:"smsRecordId"`
	ChargingRef string `json:"chargingRef,omitempty"`
}

// reasmRecord is the UDSF-persisted reassembly state.
type reasmRecord struct {
	SUPI      string               `json:"supi"`
	Dest      string               `json:"dest"`
	Ref       uint16               `json:"ref"`
	Ref16     bool                 `json:"ref16"`
	Total     int                  `json:"total"`
	Segments  map[int]reasmSegment `json:"segments"` // keyed by 1-based sequence number
	StartedAt time.Time            `json:"startedAt"`
}

// reasmKey builds the UDSF record ID for a reassembly. The
// reference-size discriminator keeps an 8-bit ref 0x2A and a 16-bit
// ref 0x002A apart (distinct IEs — TS 23.040 §9.2.3.24.1 vs
// §9.2.3.24.8).
func reasmKey(supi, dest string, c *nassms.ConcatInfo) string {
	size := 8
	if c.Ref16 {
		size = 16
	}
	return fmt.Sprintf("%s:%s:%d:%d", supi, dest, size, c.Ref)
}

// moSegment folds one decoded MO segment into the reassembly record.
// It returns the reassembled message once all parts are present
// (assembled != nil), or dup=true for an already-collected sequence
// number (idempotent: no charge, no store — the segment is still
// CP/RP-acked by the caller, exactly like a retransmission at the
// transport layer). A stored total differing from the segment's total
// restarts the record (TS 23.040 §9.2.3.24.1: the total "shall …
// remain constant for every short message which makes up the
// concatenated short message" — a mismatch means a stale/colliding
// reference). Charging is per segment (each accepted RP-DATA is one
// SM event), captured in the record and surfaced on the assembled
// message as ChargingRefs.
func (h *Handlers) moSegment(ctx context.Context, supi, smsRecordID string, up *nassms.UplinkMessage) (assembled *DeliveredSMS, dup bool, err error) {
	c := up.Concat
	key := reasmKey(supi, up.Dest, c)

	rec := reasmRecord{
		SUPI:      supi,
		Dest:      up.Dest,
		Ref:       c.Ref,
		Ref16:     c.Ref16,
		Total:     c.Total,
		Segments:  map[int]reasmSegment{},
		StartedAt: time.Now().UTC(),
	}
	got, gerr := h.st.GetRecord(ctx, realm, storageReasm, key)
	switch {
	case gerr == nil:
		var prev reasmRecord
		if uerr := json.Unmarshal(got.Body, &prev); uerr == nil && prev.Total == c.Total && prev.Segments != nil {
			rec = prev
		} else {
			h.logger.Warn("smsf: reassembly record restarted",
				"supi", supi, "ref", c.Ref, "reason", "total mismatch or undecodable record")
		}
	case errors.Is(gerr, state.ErrNotFound):
		// First segment to arrive (arrival order is free — TS 23.040
		// §9.2.3.24.1 reassembles by sequence number, not arrival).
	default:
		return nil, false, fmt.Errorf("read reassembly record: %w", gerr)
	}

	if _, exists := rec.Segments[c.Seq]; exists {
		return nil, true, nil
	}

	seg := reasmSegment{Text: up.Text, SmsRecordID: smsRecordID}
	// Per-segment MO charging — each accepted RP-DATA is one short
	// message and one charged SM event (segments are handled "like
	// any other short message", TS 23.040 §9.2.3.24.1). Best-effort,
	// same posture as the single-part path.
	if h.chf != nil {
		if cref, cerr := h.chf.ChargeSMS(ctx, supi, true); cerr != nil {
			h.logger.Warn("smsf: MO SMS segment charging failed (continuing)", "supi", supi, "err", cerr)
		} else {
			seg.ChargingRef = cref
		}
	}
	rec.Segments[c.Seq] = seg

	if len(rec.Segments) == rec.Total {
		// All parts present (sequence numbers are 1..Total, validated
		// at parse time, and duplicates never stored — so the count
		// implies completeness). Reassemble in sequence order.
		text := ""
		var refs []string
		for i := 1; i <= rec.Total; i++ {
			text += rec.Segments[i].Text
			if r := rec.Segments[i].ChargingRef; r != "" {
				refs = append(refs, r)
			}
		}
		if derr := h.st.DeleteRecord(ctx, realm, storageReasm, key); derr != nil && !errors.Is(derr, state.ErrNotFound) {
			h.logger.Warn("smsf: reassembly record delete failed", "supi", supi, "err", derr)
		}
		return &DeliveredSMS{
			SmsRecordID:  smsRecordID, // the completing segment's record ID keys the sms-log entry
			Origin:       supi,
			Destination:  up.Dest,
			Text:         text,
			At:           time.Now().UTC(),
			Segments:     rec.Total,
			ChargingRefs: refs,
		}, false, nil
	}

	raw, merr := json.Marshal(rec)
	if merr != nil {
		return nil, false, fmt.Errorf("encode reassembly record: %w", merr)
	}
	if perr := h.st.PutRecord(ctx, realm, storageReasm, key, state.Record{
		Body:        raw,
		ContentType: "application/json",
		TTL:         time.Now().UTC().Add(reassemblyTTL),
	}); perr != nil {
		return nil, false, fmt.Errorf("persist reassembly record: %w", perr)
	}
	return nil, false, nil
}
