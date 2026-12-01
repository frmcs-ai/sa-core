// Copyright (c) 2026 MakeMyTechnology. All rights reserved.
//
//go:build linux

// dl_buf_shared_test.go — unit tests for the shared per-session DL
// buffering + DLDR episode logic (dataplane/src/upf_dl_buf.c), the
// single implementation behind BOTH packet-I/O backends (socket/TUN
// upf_pkt_io.c and DPDK PMD upf_pkt_io_dpdk.c). TS 29.244 v19.5.0
// §5.2.3.1 (buffer + notify first DL packet) / §7.5.8.2 (DLDR).
//
// Most tests need NO EAL init: upf_dl_buf_hold/flush operate on a
// caller-provided upf_session_t with plain calloc/free (RTE_LOG
// pre-EAL goes to stderr). The EAL-dependent DLDR-ring round trip
// (TestDLBufDLDRRing) skips when rte_eal_init is not possible in the
// sandbox, mirroring nf/smf/internal/n4/e2e_upf_test.go.
//
// cgo is forbidden in _test.go files — the C shims live in
// dl_buf_testsupport.go.
package upf

import "testing"

// TestDLBufEpisodeAndBound — 0→1 transition returns FIRST exactly
// once per buffering episode; the buffer is bounded at
// UPF_DL_BUF_SLOTS and overflow drops the NEWEST packet.
func TestDLBufEpisodeAndBound(t *testing.T) {
	sess := dlbufTestNewSess("001010000000091", 5)
	defer sess.free()

	if got := dlbufTestHold(sess, 1, 100, 9); got != dlbufTestFirst {
		t.Fatalf("first hold = %d, want UPF_DL_BUF_FIRST(%d)", got, dlbufTestFirst)
	}
	for i := 2; i <= dlbufTestSlots; i++ {
		if got := dlbufTestHold(sess, byte(i), 100, 9); got != dlbufTestHeld {
			t.Fatalf("hold #%d = %d, want UPF_DL_BUF_HELD(%d)", i, got, dlbufTestHeld)
		}
	}
	if got := sess.bufCount(); got != dlbufTestSlots {
		t.Fatalf("buffer count = %d, want %d", got, dlbufTestSlots)
	}
	// Overflow: slot SLOTS+1 must be dropped (drop-newest), count unchanged.
	if got := dlbufTestHold(sess, 0xFF, 100, 9); got != dlbufTestDrop {
		t.Fatalf("overflow hold = %d, want UPF_DL_BUF_DROP(%d)", got, dlbufTestDrop)
	}
	if got := sess.bufCount(); got != dlbufTestSlots {
		t.Fatalf("count after overflow = %d, want %d (drop-newest)", got, dlbufTestSlots)
	}

	// nil session / nil packet are drops, not crashes.
	if got := dlbufTestHoldNil(); got != dlbufTestDrop {
		t.Fatalf("hold(nil) = %d, want UPF_DL_BUF_DROP", got)
	}
}

// TestDLBufFlushFIFO — BUFF→FORW flush drains in arrival order with
// the per-slot QFI, frees the buffer, and the next hold opens a NEW
// episode (returns FIRST again, re-arming the one-shot DLDR).
func TestDLBufFlushFIFO(t *testing.T) {
	sess := dlbufTestNewSess("001010000000092", 6)
	defer sess.free()
	far := dlbufTestNewFAR()
	defer far.free()

	dlbufTestHold(sess, 0xA1, 60, 11)
	dlbufTestHold(sess, 0xA2, 70, 12)
	dlbufTestHold(sess, 0xA3, 80, 13)

	if got := dlbufTestFlush(sess, far, false); got != 3 {
		t.Fatalf("flush = %d, want 3", got)
	}
	if sess.hasBuf() {
		t.Fatal("dl_buf not freed after flush")
	}
	wantB0 := []byte{0xA1, 0xA2, 0xA3}
	wantLen := []uint16{60, 70, 80}
	wantQFI := []uint8{11, 12, 13}
	for i := 0; i < 3; i++ {
		b0, ln, qfi := dlbufTestTxRecord(i)
		if b0 != wantB0[i] || ln != wantLen[i] || qfi != wantQFI[i] {
			t.Fatalf("flush order slot %d = (b0=%#x len=%d qfi=%d), want (b0=%#x len=%d qfi=%d)",
				i, b0, ln, qfi, wantB0[i], wantLen[i], wantQFI[i])
		}
	}

	// New episode after flush: FIRST again.
	if got := dlbufTestHold(sess, 0xB1, 90, 14); got != dlbufTestFirst {
		t.Fatalf("post-flush hold = %d, want UPF_DL_BUF_FIRST (episode reset)", got)
	}

	// Idempotent flush of an already-empty session returns 0.
	dlbufTestFlush(sess, far, false)
	if got := dlbufTestFlush(sess, far, false); got != 0 {
		t.Fatalf("double flush = %d, want 0", got)
	}
}

// TestDLBufFlushTxFailureStillDrains — a failing transmit (socket
// path: gtpu_encode error / fd closed; PMD path: mbuf alloc or
// tx_burst failure) skips packets but still drains and frees the
// buffer, matching the historical socket-loop posture.
func TestDLBufFlushTxFailureStillDrains(t *testing.T) {
	sess := dlbufTestNewSess("001010000000093", 7)
	defer sess.free()
	far := dlbufTestNewFAR()
	defer far.free()

	dlbufTestHold(sess, 1, 60, 1)
	dlbufTestHold(sess, 2, 60, 1)

	if got := dlbufTestFlush(sess, far, true); got != 0 {
		t.Fatalf("flush with failing tx = %d, want 0", got)
	}
	if sess.hasBuf() {
		t.Fatal("dl_buf not freed after failed-tx flush")
	}
}

// TestDLBufTruncation — packets longer than UPF_DL_BUF_PKT_SZ are
// truncated at buffering time (historical socket-path behaviour).
func TestDLBufTruncation(t *testing.T) {
	sess := dlbufTestNewSess("001010000000094", 8)
	defer sess.free()
	far := dlbufTestNewFAR()
	defer far.free()

	dlbufTestHold(sess, 1, dlbufTestPktSize+400, 1)
	if got := dlbufTestFlush(sess, far, false); got != 1 {
		t.Fatalf("flush = %d, want 1", got)
	}
	if _, ln, _ := dlbufTestTxRecord(0); int(ln) != dlbufTestPktSize {
		t.Fatalf("stored len = %d, want truncation to %d", ln, dlbufTestPktSize)
	}
}

// TestDLBufDetach — the PMD split: upf_dl_buf_detach on the control
// thread hands over ownership (session pointer cleared, second
// detach empty) and the detached buffer drains FIFO via
// upf_dl_buf_flush_buf on the poll lcore.
func TestDLBufDetach(t *testing.T) {
	sess := dlbufTestNewSess("001010000000095", 9)
	defer sess.free()
	far := dlbufTestNewFAR()
	defer far.free()

	dlbufTestHold(sess, 0xC1, 60, 21)
	dlbufTestHold(sess, 0xC2, 60, 22)

	if got := dlbufTestFlushDetached(sess, far); got != 2 {
		t.Fatalf("detached flush = %d, want 2", got)
	}
	if sess.hasBuf() {
		t.Fatal("session still owns dl_buf after detach")
	}
	b00, _, qfi0 := dlbufTestTxRecord(0)
	b01, _, qfi1 := dlbufTestTxRecord(1)
	if b00 != 0xC1 || b01 != 0xC2 || qfi0 != 21 || qfi1 != 22 {
		t.Fatalf("detached flush order = (%#x,q%d),(%#x,q%d), want (0xC1,q21),(0xC2,q22)",
			b00, qfi0, b01, qfi1)
	}
	// Nothing left to detach.
	if got := dlbufTestFlushDetached(sess, far); got != -1 {
		t.Fatalf("second detach = %d, want -1 (empty)", got)
	}
}

// TestDLBufDLDRRing — EAL-dependent round trip: hold's FIRST verdict
// plus upf_dl_buf_dldr_notify lands exactly ONE §7.5.8.2 DLDR record
// on the §7.5.8 report ring, carrying IMSI/PSI/QFI/DSCP for the Go
// consumer (report.go → report_wire.go); the episode re-arms after a
// BUFF→FORW flush.
func TestDLBufDLDRRing(t *testing.T) {
	if !dlbufTestEALUp() {
		t.Skip("skip: rte_eal_init --no-huge --in-memory failed in this environment")
	}

	const imsi = "001010000000096"
	if !dlbufTestCreateDPSession(imsi, 5) {
		t.Fatal("upf_dp_session_create failed")
	}
	defer dlbufTestDeleteDPSession(imsi, 5)
	sess := dlbufTestGetDPSession(imsi, 5)

	// Drain leftovers so the assertions below see only our record.
	for {
		if _, ok := dlbufTestDrainOne(); !ok {
			break
		}
	}

	if got := dlbufTestHold(sess, 1, 100, 9); got != dlbufTestFirst {
		t.Fatalf("hold = %d, want FIRST", got)
	}
	if got := dlbufTestNotify(sess, 9, 0x2E); got != 0 {
		t.Fatalf("dldr_notify = %d, want 0", got)
	}

	rec, ok := dlbufTestDrainOne()
	if !ok {
		t.Fatal("no DLDR record on the report ring")
	}
	if rec.Type != dlbufTestDLDRType || rec.IMSI != imsi || rec.PSI != 5 ||
		rec.QFI != 9 || rec.DSCP != 0x2E {
		t.Fatalf("DLDR record = %+v, want type=%d imsi=%s psi=5 qfi=9 dscp=0x2e",
			rec, dlbufTestDLDRType, imsi)
	}

	// Second packet in the same episode: HELD, no second notify by
	// the caller contract — ring must stay empty.
	if got := dlbufTestHold(sess, 2, 100, 9); got != dlbufTestHeld {
		t.Fatalf("second hold = %d, want HELD", got)
	}
	if _, ok := dlbufTestDrainOne(); ok {
		t.Fatal("ring should be empty within a buffering episode")
	}

	// Flush (BUFF→FORW) resets the episode: next hold is FIRST again.
	far := dlbufTestNewFAR()
	defer far.free()
	if got := dlbufTestFlush(sess, far, false); got != 2 {
		t.Fatalf("flush = %d, want 2", got)
	}
	if got := dlbufTestHold(sess, 3, 100, 9); got != dlbufTestFirst {
		t.Fatalf("post-flush hold = %d, want FIRST (DLDR re-armed)", got)
	}
}
