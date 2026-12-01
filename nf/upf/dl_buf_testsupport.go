// Copyright (c) 2026 MakeMyTechnology. All rights reserved.
//
//go:build linux

// dl_buf_testsupport.go — cgo shims for dl_buf_shared_test.go.
//
// Go forbids cgo inside _test.go files, so the C access needed to
// unit-test the shared DL-buffer implementation (dataplane/src/
// upf_dl_buf.c — see that file and upf_dl_buf.h for the TS 29.244
// §5.2.3.1 / §7.5.8.2 grounding) lives here. Everything is
// unexported and only referenced from the test; the Go linker drops
// it from production binaries.
//
// upf_session_t / upf_far_t are __attribute__((packed)) so cgo can't
// expose their fields — all struct access goes through the C helpers
// in the preamble.
package upf

/*
#cgo CFLAGS: -I${SRCDIR}/dataplane/include

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "upf_types.h"
#include "upf_dl_buf.h"
#include "upf_dp_api.h"
#include "upf_report.h"

// ── packed-struct accessors ──

static upf_session_t *dlbuf_test_sess_new(const char *imsi, uint8_t psi)
{
	upf_session_t *s = calloc(1, sizeof(*s));
	if (s) {
		snprintf(s->imsi, sizeof(s->imsi), "%s", imsi);
		s->pdu_session_id = psi;
		s->active = true;
	}
	return s;
}

static void dlbuf_test_sess_free(upf_session_t *s)
{
	if (s) {
		free(s->dl_buf);
		free(s);
	}
}

static int dlbuf_test_sess_has_buf(upf_session_t *s) { return s && s->dl_buf != NULL; }

static unsigned dlbuf_test_sess_buf_count(upf_session_t *s)
{
	return (s && s->dl_buf) ? s->dl_buf->count : 0;
}

static upf_far_t *dlbuf_test_far_new(void)
{
	upf_far_t *f = calloc(1, sizeof(*f));
	if (f) {
		f->far_id = 1;
		f->action = 1;         // FORW
		f->ohc_type = 1;       // GTP-U/UDP/IPv4
		f->ohc_teid = 0x1234;
		f->ohc_peer_addr = 0x7f000001;
		f->ohc_peer_port = 2152;
		f->active = true;
	}
	return f;
}

// ── FIFO recorder TX callback ──

#define DLBUF_TEST_TX_MAX 64
static int            dlbuf_test_tx_n = 0;
static int            dlbuf_test_tx_fail = 0;
static unsigned char  dlbuf_test_tx_qfi[DLBUF_TEST_TX_MAX];
static unsigned short dlbuf_test_tx_len[DLBUF_TEST_TX_MAX];
static unsigned char  dlbuf_test_tx_b0[DLBUF_TEST_TX_MAX];

static int dlbuf_test_tx_cb(void *ctx, const upf_far_t *far, uint8_t qfi,
                            const uint8_t *ip_pkt, uint16_t ip_len)
{
	(void)ctx; (void)far;
	if (dlbuf_test_tx_fail) return -1;
	if (dlbuf_test_tx_n < DLBUF_TEST_TX_MAX) {
		dlbuf_test_tx_qfi[dlbuf_test_tx_n] = qfi;
		dlbuf_test_tx_len[dlbuf_test_tx_n] = ip_len;
		dlbuf_test_tx_b0[dlbuf_test_tx_n]  = ip_pkt[0];
		dlbuf_test_tx_n++;
	}
	return 0;
}

static void dlbuf_test_tx_reset(int fail)
{
	dlbuf_test_tx_n = 0;
	dlbuf_test_tx_fail = fail;
}

// cgo can call static functions but not reference static arrays —
// recorder access goes through these.
static int            dlbuf_test_get_n(void)    { return dlbuf_test_tx_n; }
static unsigned char  dlbuf_test_get_b0(int i)  { return dlbuf_test_tx_b0[i]; }
static unsigned short dlbuf_test_get_len(int i) { return dlbuf_test_tx_len[i]; }
static unsigned char  dlbuf_test_get_qfi(int i) { return dlbuf_test_tx_qfi[i]; }

static int dlbuf_test_flush_sess(upf_session_t *s, const upf_far_t *f)
{
	return upf_dl_buf_flush(s, f, dlbuf_test_tx_cb, NULL);
}

static int dlbuf_test_flush_detached(upf_session_t *s, const upf_far_t *f)
{
	upf_dl_buf_t *b = upf_dl_buf_detach(s);
	if (!b) return -1;
	return upf_dl_buf_flush_buf(b, f, dlbuf_test_tx_cb, NULL);
}

// ── EAL bring-up for the DLDR-ring round trip (skippable) ──

static int dlbuf_test_eal_up(void)
{
	static char a0[] = "upftest", a1[] = "--no-huge", a2[] = "--in-memory",
	            a3[] = "-l", a4[] = "0", a5[] = "--log-level=lib.eal:4";
	static char *argv[] = {a0, a1, a2, a3, a4, a5};
	return upf_dp_init(6, argv);
}

static void dlbuf_test_dldr_read(const upf_report_t *r, uint8_t *typ,
                                 uint8_t *psi, char *imsi, size_t imsi_sz,
                                 uint8_t *qfi, uint8_t *dscp)
{
	*typ = r->type;
	*psi = r->pdu_session_id;
	snprintf(imsi, imsi_sz, "%s", r->imsi);
	*qfi = r->u.dldr.qfi;
	*dscp = r->u.dldr.dscp;
}
*/
import "C"

import "unsafe"

// Shared-implementation constants and return codes mirrored for the test.
const (
	dlbufTestSlots     = int(C.UPF_DL_BUF_SLOTS)
	dlbufTestPktSize   = int(C.UPF_DL_BUF_PKT_SZ)
	dlbufTestHeld      = int(C.UPF_DL_BUF_HELD)
	dlbufTestFirst     = int(C.UPF_DL_BUF_FIRST)
	dlbufTestDrop      = int(C.UPF_DL_BUF_DROP)
	dlbufTestDLDRType  = int(C.UPF_REPORT_DLDR)
)

type dlbufTestSess struct{ p *C.upf_session_t }
type dlbufTestFAR struct{ p *C.upf_far_t }

func dlbufTestNewSess(imsi string, psi uint8) dlbufTestSess {
	ci := C.CString(imsi)
	defer C.free(unsafe.Pointer(ci))
	return dlbufTestSess{C.dlbuf_test_sess_new(ci, C.uint8_t(psi))}
}

func (s dlbufTestSess) free()         { C.dlbuf_test_sess_free(s.p) }
func (s dlbufTestSess) hasBuf() bool  { return C.dlbuf_test_sess_has_buf(s.p) != 0 }
func (s dlbufTestSess) bufCount() int { return int(C.dlbuf_test_sess_buf_count(s.p)) }

func dlbufTestNewFAR() dlbufTestFAR { return dlbufTestFAR{C.dlbuf_test_far_new()} }
func (f dlbufTestFAR) free()        { C.free(unsafe.Pointer(f.p)) }

// dlbufTestHold buffers one synthetic packet (first byte b0) of the
// given size with the given QFI; returns the upf_dl_buf_hold verdict.
func dlbufTestHold(s dlbufTestSess, b0 byte, size int, qfi uint8) int {
	pkt := make([]byte, size)
	pkt[0] = b0
	return int(C.upf_dl_buf_hold(s.p, (*C.uint8_t)(unsafe.Pointer(&pkt[0])),
		C.uint16_t(size), C.uint8_t(qfi)))
}

// dlbufTestHoldNil exercises the nil-argument guard.
func dlbufTestHoldNil() int { return int(C.upf_dl_buf_hold(nil, nil, 0, 0)) }

// dlbufTestFlush drains via upf_dl_buf_flush with the recorder TX
// callback (failTX simulates a backend transmit failure).
func dlbufTestFlush(s dlbufTestSess, f dlbufTestFAR, failTX bool) int {
	fail := C.int(0)
	if failTX {
		fail = 1
	}
	C.dlbuf_test_tx_reset(fail)
	return int(C.dlbuf_test_flush_sess(s.p, f.p))
}

// dlbufTestFlushDetached exercises the PMD split: upf_dl_buf_detach
// on one "thread half" then upf_dl_buf_flush_buf on the other.
// Returns -1 when there was nothing to detach.
func dlbufTestFlushDetached(s dlbufTestSess, f dlbufTestFAR) int {
	C.dlbuf_test_tx_reset(0)
	return int(C.dlbuf_test_flush_detached(s.p, f.p))
}

// dlbufTestTxRecord returns the recorder entry i: first payload byte,
// stored length and per-slot QFI, in flush (FIFO) order.
func dlbufTestTxRecord(i int) (b0 byte, length uint16, qfi uint8) {
	ci := C.int(i)
	return byte(C.dlbuf_test_get_b0(ci)), uint16(C.dlbuf_test_get_len(ci)),
		uint8(C.dlbuf_test_get_qfi(ci))
}

func dlbufTestTxCount() int { return int(C.dlbuf_test_get_n()) }

// dlbufTestEALUp initialises the DPDK EAL (--no-huge --in-memory) +
// session table + §7.5.8 report ring; false when the sandbox can't.
func dlbufTestEALUp() bool { return C.dlbuf_test_eal_up() == 0 }

func dlbufTestCreateDPSession(imsi string, psi uint8) bool {
	ci := C.CString(imsi)
	defer C.free(unsafe.Pointer(ci))
	dnn := C.CString("internet")
	defer C.free(unsafe.Pointer(dnn))
	return C.upf_dp_session_create(ci, C.uint8_t(psi), dnn, 1, 0xFFFFFF, 0x0A2D0002) != nil
}

func dlbufTestGetDPSession(imsi string, psi uint8) dlbufTestSess {
	ci := C.CString(imsi)
	defer C.free(unsafe.Pointer(ci))
	return dlbufTestSess{C.upf_dp_session_get(ci, C.uint8_t(psi))}
}

func dlbufTestDeleteDPSession(imsi string, psi uint8) {
	ci := C.CString(imsi)
	defer C.free(unsafe.Pointer(ci))
	C.upf_dp_session_delete(ci, C.uint8_t(psi))
}

// dlbufTestNotify raises the §7.5.8.2 DLDR for the session.
func dlbufTestNotify(s dlbufTestSess, qfi, dscp uint8) int {
	return int(C.upf_dl_buf_dldr_notify(s.p, C.uint8_t(qfi), C.uint8_t(dscp)))
}

type dlbufTestDLDR struct {
	Type int
	IMSI string
	PSI  uint8
	QFI  uint8
	DSCP uint8
}

// dlbufTestDrainOne pops one record from the §7.5.8 report ring;
// ok=false when the ring is empty (or uninitialised).
func dlbufTestDrainOne() (dlbufTestDLDR, bool) {
	var rec C.upf_report_t
	if C.upf_report_drain(&rec, 1) != 1 {
		return dlbufTestDLDR{}, false
	}
	var typ, psi, qfi, dscp C.uint8_t
	imsi := make([]C.char, 16)
	C.dlbuf_test_dldr_read(&rec, &typ, &psi, &imsi[0], 16, &qfi, &dscp)
	return dlbufTestDLDR{
		Type: int(typ),
		IMSI: C.GoString(&imsi[0]),
		PSI:  uint8(psi),
		QFI:  uint8(qfi),
		DSCP: uint8(dscp),
	}, true
}
