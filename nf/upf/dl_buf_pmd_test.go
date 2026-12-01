// Copyright (c) 2026 MakeMyTechnology. All rights reserved.
//
//go:build linux && upf_pmd_e2e

// dl_buf_pmd_test.go — runtime verification of the DPDK PMD DL
// buffering + BUFF→FORW flush path (TS 29.244 §5.2.3.1) against the
// FAST_PATH build of libupf_dp.so, using net_ring loopback vdevs so
// the REAL pmd_poll_loop, dl_flush_ring handoff and mbuf alloc/
// rte_eth_tx_burst path run without hugepages or a NIC. See
// dl_buf_pmd_testsupport.go for how to run it.
//
// What this does NOT cover (needs packet injection, i.e. a TAP PMD
// + NET_ADMIN or real hardware): the classify→BUFF verdict inside
// process_dl_mbuf. That branch is 10 lines calling the same shared
// upf_dl_buf_hold/upf_dl_buf_dldr_notify already unit-tested in
// dl_buf_shared_test.go, and is reviewed-by-symmetry against the
// socket path.
package upf

import (
	"path/filepath"
	"testing"
	"time"
)

func TestPMDDLBuffering(t *testing.T) {
	drvdir, err := filepath.Abs("../../libs/dpdk-25.11/build/drivers")
	if err != nil {
		t.Fatal(err)
	}
	if !pmdTestEALUp(drvdir) {
		t.Skip("skip: rte_eal_init with net_ring vdevs failed in this environment")
	}
	switch ret := pmdTestPktIOInit(); {
	case ret > 0:
		t.Skip("skip: no PMD ports (socket fallback) — net_ring vdevs not loaded")
	case ret < 0:
		t.Fatalf("upf_dp_pkt_io_init = %d", ret)
	}
	if !pmdTestIsFastpath() {
		t.Skip("skip: linked libupf_dp.so is the socket build — " +
			"rebuild with: make -C nf/upf/dataplane FAST_PATH=1")
	}

	const imsi, psi = "001010000000097", uint8(5)
	if !dlbufTestCreateDPSession(imsi, psi) {
		t.Fatal("upf_dp_session_create failed")
	}
	defer dlbufTestDeleteDPSession(imsi, psi)
	if !pmdTestAddBuffFAR(imsi, psi, 1) {
		t.Fatal("upf_dp_add_far(BUFF) failed")
	}

	// Buffer 3 DL packets through the shared hold path (the same
	// call process_dl_mbuf makes on a BUFF verdict) and check the
	// one-shot §7.5.8.2 DLDR lands on the report ring in PMD mode.
	sess := dlbufTestGetDPSession(imsi, psi)
	for {
		if _, ok := dlbufTestDrainOne(); !ok {
			break
		}
	}
	if got := dlbufTestHold(sess, 0xD1, 120, 9); got != dlbufTestFirst {
		t.Fatalf("hold #1 = %d, want FIRST", got)
	}
	if got := dlbufTestNotify(sess, 9, 0); got != 0 {
		t.Fatalf("dldr_notify = %d", got)
	}
	dlbufTestHold(sess, 0xD2, 120, 9)
	dlbufTestHold(sess, 0xD3, 120, 9)
	if rec, ok := dlbufTestDrainOne(); !ok || rec.Type != dlbufTestDLDRType {
		t.Fatalf("DLDR record in PMD mode = %+v ok=%v", rec, ok)
	}

	// Start the real PMD poll loop, then flip the FAR BUFF→FORW on
	// this (control) thread: upf_pkt_io_flush_dl_buf detaches the
	// buffer onto the dl_flush_ring; the poll lcore drains it and
	// transmits 3 GTP-U mbufs on the net_ring N3 port.
	go pmdTestPktIORun()
	defer pmdTestPktIOStop()

	if !pmdTestActivateFAR(imsi, psi, 1) {
		t.Fatal("upf_dp_update_far (BUFF→FORW) failed")
	}

	deadline := time.Now().Add(5 * time.Second)
	for pmdTestDLPkts() < 3 {
		if time.Now().After(deadline) {
			t.Fatalf("PMD flush: dl_pkts = %d after 5s, want >= 3", pmdTestDLPkts())
		}
		time.Sleep(10 * time.Millisecond)
	}
}
