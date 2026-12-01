// Copyright (c) 2026 MakeMyTechnology. All rights reserved.

//go:build upf_e2e

// This end-to-end test drives the REAL ported UPF (DPDK dataplane +
// PFCP server) with the SMF's real N4 client over the wire. It is
// gated behind the `upf_e2e` build tag because it pulls in cgo +
// DPDK (libupf_dp.so); normal `go test ./...` stays cgo-free.
//
// Run (from repo root, DPDK built under libs/dpdk-25.11/build):
//
//	PKG_CONFIG_PATH=$PWD/libs/dpdk-25.11/build/meson-private \
//	CGO_ENABLED=1 \
//	UPF_DPDK_DRIVER_DIR=$PWD/libs/dpdk-25.11/build/drivers \
//	UPF_EAL_EXTRA_ARGS="--no-huge --file-prefix=upfe2e" \
//	go test -tags upf_e2e -run TestN4_SMF_to_UPF ./nf/smf/internal/n4/
//
// The UPF's N6 TUN setup needs NET_ADMIN; without it the control
// plane + DPDK session table still work, which is exactly what this
// N4 test exercises (session install/modify/delete, not forwarding).
package n4

import (
	"context"
	"net/netip"
	"os"
	"testing"
	"time"

	"github.com/makemytechnology/mmt-studio-core/nf/upf"
	"github.com/makemytechnology/mmt-studio-core/nf/upf/pfcp"
)

// TestN4_SMF_to_UPF stands up the real UPF (DPDK dataplane + PFCP/N4
// server) and drives it with the SMF's N4 client through the full
// TS 29.244 session lifecycle:
//
//	Association Setup      (§6.2.6)  — client.Start
//	Session Establishment  (§7.5.2)  — client.EstablishSession → UP F-SEID + N3 F-TEID
//	Session Modification   (§7.5.4)  — client.ActivateDownlink (gNB tunnel)
//	Session Deletion       (§7.5.6)  — client.DeleteSession
//
// It asserts the UPF's C session table count tracks 0 → 1 → 0, i.e.
// the SMF's rules actually reached the DPDK dataplane over the wire.
func TestN4_SMF_to_UPF(t *testing.T) {
	// Point the UPF's EAL at the vendored driver dir and run without
	// file-backed hugepages (CI / restricted sandboxes).
	if os.Getenv("UPF_EAL_EXTRA_ARGS") == "" {
		os.Setenv("UPF_EAL_EXTRA_ARGS", "--no-huge --file-prefix=upfe2e")
	}
	os.Setenv("UPF_MODE", "socket")
	os.Setenv("UPF_DPDK_MEM_MB", "256")

	// 1. Bring up the real UPF dataplane (DPDK EAL + session table).
	if err := upf.Default.Init(); err != nil {
		t.Skipf("skip: UPF dataplane init failed (need DPDK + hugepages/--no-huge): %v", err)
	}
	defer upf.Default.Shutdown()
	if upf.Bridge().SessionCount() != 0 {
		t.Fatalf("UPF session count = %d at start, want 0", upf.Bridge().SessionCount())
	}

	// 2. UPF-side PFCP/N4 server on an ephemeral port.
	srv, err := pfcp.NewTransport("127.0.0.1:0")
	if err != nil {
		t.Fatalf("UPF PFCP transport: %v", err)
	}
	defer srv.Close()
	_ = pfcp.NewHandler(srv, upf.NewManagerHook(upf.Bridge()))
	upfAddr := srv.LocalAddr().String()

	// 3. The SMF's real N4 client, pointed at the UPF.
	cli, err := New(Config{
		UPFAddr:        upfAddr,
		NodeID:         "127.0.0.1",
		RequestTimeout: 5 * time.Second,
	})
	if err != nil {
		t.Fatalf("n4.New: %v", err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	// 4. Association Setup (§6.2.6).
	if err := cli.Start(ctx); err != nil {
		t.Fatalf("N4 association setup: %v", err)
	}
	defer cli.Stop(ctx)

	// 5. Session Establishment (§7.5.2) — the UPF installs PDRs/FARs
	//    and chooses the N3 (uplink) F-TEID.
	ueIP := netip.MustParseAddr("10.45.0.1")
	res, err := cli.EstablishSession(ctx, EstablishParams{
		DefaultQFI:   1,
		CPSEID:       0x0000_0001,
		SUPI:         "imsi-001010000000001",
		PDUSessionID: 5,
		UEIP:         ueIP,
		DNN:          "internet",
		// Session-AMBR → §7.5.2.5 Create QER (100/200 Mbps in kbps).
		AmbrULKbps: 100_000,
		AmbrDLKbps: 200_000,
	})
	if err != nil {
		t.Fatalf("N4 session establishment: %v", err)
	}
	if res.UPSEID == 0 {
		t.Fatalf("establishment: UPF returned zero UP F-SEID")
	}
	if res.N3TEID == 0 {
		t.Fatalf("establishment: UPF returned no N3 F-TEID in Created PDR")
	}
	if n := upf.Bridge().SessionCount(); n != 1 {
		t.Fatalf("UPF session count = %d after establishment, want 1", n)
	}
	t.Logf("UPF installed session: UP-SEID=%#x N3-TEID=%#x N3-addr=%s",
		res.UPSEID, res.N3TEID, res.N3Addr)

	// 6. Session Modification (§7.5.4) — activate the downlink toward
	//    the gNB's N3 endpoint.
	gnbIP := netip.MustParseAddr("192.168.1.1")
	if err := cli.ActivateDownlink(ctx, res.UPSEID, gnbIP, 0x5678); err != nil {
		t.Fatalf("N4 session modification (downlink activate): %v", err)
	}
	if n := upf.Bridge().SessionCount(); n != 1 {
		t.Fatalf("UPF session count = %d after modification, want 1", n)
	}

	// 7. Session Deletion (§7.5.6).
	if err := cli.DeleteSession(ctx, res.UPSEID); err != nil {
		t.Fatalf("N4 session deletion: %v", err)
	}
	if n := upf.Bridge().SessionCount(); n != 0 {
		t.Fatalf("UPF session count = %d after deletion, want 0", n)
	}

	// 8. Heartbeat (§6.2.2) still answered post-lifecycle.
	if err := cli.Check(ctx); err != nil {
		t.Fatalf("N4 heartbeat after lifecycle: %v", err)
	}
}
