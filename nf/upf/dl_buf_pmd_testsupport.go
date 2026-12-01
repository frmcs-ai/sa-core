// Copyright (c) 2026 MakeMyTechnology. All rights reserved.
//
//go:build linux && upf_pmd_e2e

// dl_buf_pmd_testsupport.go — cgo shims for dl_buf_pmd_test.go (cgo
// is forbidden in _test.go files). Gated behind the upf_pmd_e2e tag
// because it is only meaningful against a FAST_PATH build of
// libupf_dp.so:
//
//	make -C nf/upf/dataplane clean && make -C nf/upf/dataplane FAST_PATH=1
//	go test -tags upf_pmd_e2e -run TestPMDDLBuffering ./nf/upf/
//	make -C nf/upf/dataplane clean && make -C nf/upf/dataplane   # restore
//
// The test brings the EAL up with two net_ring loopback vdevs (no
// hugepages, no NET_ADMIN, no NIC) so the REAL PMD poll loop, the
// BUFF→FORW flush-handoff rte_ring and the mbuf alloc/tx path run
// exactly as in production upf_pkt_io_dpdk.c.
package upf

/*
#cgo CFLAGS: -I${SRCDIR}/dataplane/include
#cgo LDFLAGS: -L${SRCDIR}/../../libs/dpdk-25.11/build/lib -lrte_ring

#include <stdio.h>
#include <stdlib.h>
#include "upf_types.h"
#include "upf_dp_api.h"

// librte_ring is already linked via libupf_dp.so; declare the one
// lookup we need instead of dragging the DPDK include tree into cgo.
extern void *rte_ring_lookup(const char *name);

// The BUFF→FORW handoff ring only exists in the FAST_PATH build
// (upf_pkt_io_dpdk.c upf_pkt_io_init) — use it to detect that the
// linked libupf_dp.so is actually the PMD flavour.
static int pmd_test_is_fastpath(void)
{
	return rte_ring_lookup("upf_dl_flush_ring") != NULL;
}

static int pmd_test_eal_up(const char *drvdir)
{
	static char d_mempool[512], d_ring[512];
	static char a0[] = "upfpmdtest", a1[] = "--no-huge", a2[] = "--in-memory",
	            a3[] = "-l", a4[] = "0", a5[] = "-d", a6[] = "-d",
	            a7[] = "--vdev=net_ring0", a8[] = "--vdev=net_ring1",
	            a9[] = "--log-level=lib.eal:4",
	            a10[] = "-m", a11[] = "256";
	snprintf(d_mempool, sizeof(d_mempool), "%s/librte_mempool_ring.so", drvdir);
	snprintf(d_ring, sizeof(d_ring), "%s/librte_net_ring.so", drvdir);
	static char *argv[] = {a0, a1, a2, a3, a4, a5, d_mempool, a6, d_ring,
	                       a7, a8, a9, a10, a11};
	// Shrink the mbuf pool / rings to CI scale before init — the
	// production knob (upf_dp_set_pmd_tuning) exists for exactly this.
	upf_dp_set_pmd_tuning(2048, 128, 128);
	return upf_dp_init(14, argv);
}

static unsigned long long pmd_test_dl_pkts(void)
{
	upf_dp_io_stats_t s;
	upf_dp_get_io_stats(&s);
	return s.dl_pkts;
}
*/
import "C"

import "unsafe"

func pmdTestEALUp(driverDir string) bool {
	cd := C.CString(driverDir)
	defer C.free(unsafe.Pointer(cd))
	return C.pmd_test_eal_up(cd) == 0
}

func pmdTestIsFastpath() bool { return C.pmd_test_is_fastpath() != 0 }

// pmdTestPktIOInit initialises the PMD ports/mempool; 0 = PMD ready,
// >0 = no PMD ports (socket fallback), <0 = error.
func pmdTestPktIOInit() int {
	n3 := C.CString("0.0.0.0")
	defer C.free(unsafe.Pointer(n3))
	tunName := C.CString("")
	defer C.free(unsafe.Pointer(tunName))
	tunAddr := C.CString("")
	defer C.free(unsafe.Pointer(tunAddr))
	return int(C.upf_dp_pkt_io_init(n3, 2152, tunName, tunAddr))
}

// pmdTestPktIORun blocks in the PMD poll loop — call on a goroutine.
func pmdTestPktIORun() { C.upf_dp_pkt_io_run() }

func pmdTestPktIOStop() { C.upf_dp_pkt_io_stop() }

func pmdTestAddBuffFAR(imsi string, psi uint8, farID uint32) bool {
	ci := C.CString(imsi)
	defer C.free(unsafe.Pointer(ci))
	// action=2 BUFF (TS 29.244 §8.2.26), no tunnel info yet.
	return C.upf_dp_add_far(ci, C.uint8_t(psi), C.uint32_t(farID),
		2, 0, 0, 0, 0, 1) == 0
}

// pmdTestActivateFAR drives the §7.5.4.3 BUFF→FORW transition
// (upf_dp_update_far), which enqueues the detached buffer on the
// flush-handoff ring; returns the flush return value (packets QUEUED
// in PMD mode).
func pmdTestActivateFAR(imsi string, psi uint8, farID uint32) bool {
	ci := C.CString(imsi)
	defer C.free(unsafe.Pointer(ci))
	return C.upf_dp_update_far(ci, C.uint8_t(psi), C.uint32_t(farID),
		0xDEAD, 0x7F000001, 2152) == 0
}

func pmdTestDLPkts() uint64 { return uint64(C.pmd_test_dl_pkts()) }
