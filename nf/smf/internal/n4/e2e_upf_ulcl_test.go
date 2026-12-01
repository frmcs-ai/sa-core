// Copyright (c) 2026 MakeMyTechnology. All rights reserved.

//go:build upf_e2e

// This end-to-end test proves the ULCL fast path moves REAL packets
// through the C dataplane (TS 29.244 §5.17.2, TS 23.501 §5.6.4.2) —
// the two legs that used to be documented gaps in nf/upf/DESIGN.md §5:
//
//	leg 1 (breakout): N3 GTP-U in → UL classify (breakout PDR SDF) →
//	  UL FAR Outer Header Creation (§8.2.56) → GTP-U out toward the
//	  local PSA2's N9 endpoint.
//	leg 2 (return):   N9 GTP-U in on the anchor's CORE-source demux
//	  key → DL pipeline (direction flag, not blanket-UL) → session DL
//	  FAR → GTP-U out toward the gNB.
//
// One process holds the one allowed C dataplane (EAL/TUN/GTP-U
// singleton) as the anchor UPF; the gNB and the local PSA2 are plain
// UDP sockets on distinct loopback addresses, port 2152 (the UPF
// socket binds 0.0.0.0:2152 with SO_REUSEADDR; specific-address binds
// with SO_REUSEADDR coexist and win delivery for their address).
//
// Run (from repo root, DPDK built under libs/dpdk-25.11/build):
//
//	CGO_ENABLED=1 \
//	UPF_EAL_EXTRA_ARGS="--no-huge --file-prefix=upfulcl" \
//	go test -tags upf_e2e -run TestN4_ULCL_Dataplane ./nf/smf/internal/n4/
//
// Keep -run scoped to ONE upf_e2e test per process: the C dataplane
// is a process-wide singleton and EAL does not re-init after cleanup.
package n4

import (
	"context"
	"encoding/binary"
	"net"
	"net/netip"
	"os"
	"syscall"
	"testing"
	"time"

	"github.com/makemytechnology/mmt-studio-core/nf/upf"
	"github.com/makemytechnology/mmt-studio-core/nf/upf/pfcp"
)

// ── GTP-U v1 test codec (TS 29.281; mirrors dataplane/src/upf_gtpu.c) ──

// gtpuEncap builds a G-PDU. qfi>0 adds the PDU Session Container
// extension (TS 38.415 §5.5.2.1) exactly as upf_gtpu.c encodes it.
func gtpuEncap(teid uint32, qfi uint8, inner []byte) []byte {
	if qfi > 0 {
		b := make([]byte, 16+len(inner))
		b[0] = 0x30 | 0x10 | 0x04 // ver=1, PT=GTP, E=1
		b[1] = 0xFF               // G-PDU
		binary.BigEndian.PutUint16(b[2:], uint16(len(inner)+8))
		binary.BigEndian.PutUint32(b[4:], teid)
		b[11] = 0x85 // NextExtHdr: PDU Session Container
		b[12] = 1    // ext length (4-byte units)
		b[13] = 0x00 // PDU type 0 (DL PDU SESSION INFORMATION)
		b[14] = qfi & 0x3F
		b[15] = 0 // no more extensions
		copy(b[16:], inner)
		return b
	}
	b := make([]byte, 8+len(inner))
	b[0] = 0x30 | 0x10 // ver=1, PT=GTP
	b[1] = 0xFF
	binary.BigEndian.PutUint16(b[2:], uint16(len(inner)))
	binary.BigEndian.PutUint32(b[4:], teid)
	copy(b[8:], inner)
	return b
}

// gtpuParse returns (teid, qfi, inner payload) of a received G-PDU.
func gtpuParse(t *testing.T, b []byte) (uint32, uint8, []byte) {
	t.Helper()
	if len(b) < 8 || (b[0]&0xE0) != 0x20 || b[1] != 0xFF {
		t.Fatalf("not a GTP-U G-PDU: % X", b[:min(len(b), 16)])
	}
	teid := binary.BigEndian.Uint32(b[4:])
	hdrLen, qfi := 8, uint8(0)
	if b[0]&0x07 != 0 { // any of E/S/PN → 4 opt bytes
		hdrLen = 12
		if b[0]&0x04 != 0 { // E flag: walk extensions
			next := b[11]
			for next != 0 && hdrLen < len(b) {
				extLen := int(b[hdrLen]) * 4
				if extLen == 0 {
					t.Fatalf("zero-length GTP-U extension")
				}
				if next == 0x85 {
					qfi = b[hdrLen+2] & 0x3F
				}
				next = b[hdrLen+extLen-1]
				hdrLen += extLen
			}
		}
	}
	return teid, qfi, b[hdrLen:]
}

// ipv4UDP builds a minimal IPv4+UDP packet with a valid IP header
// checksum (UDP checksum 0 — legal for IPv4, RFC 768).
func ipv4UDP(src, dst netip.Addr, sport, dport uint16, payload []byte) []byte {
	total := 20 + 8 + len(payload)
	b := make([]byte, total)
	b[0] = 0x45
	binary.BigEndian.PutUint16(b[2:], uint16(total))
	b[8] = 64 // TTL
	b[9] = 17 // UDP
	s4, d4 := src.As4(), dst.As4()
	copy(b[12:], s4[:])
	copy(b[16:], d4[:])
	var sum uint32
	for i := 0; i < 20; i += 2 {
		sum += uint32(binary.BigEndian.Uint16(b[i:]))
	}
	for sum>>16 != 0 {
		sum = sum&0xFFFF + sum>>16
	}
	binary.BigEndian.PutUint16(b[10:], ^uint16(sum))
	binary.BigEndian.PutUint16(b[20:], sport)
	binary.BigEndian.PutUint16(b[22:], dport)
	binary.BigEndian.PutUint16(b[24:], uint16(8+len(payload)))
	copy(b[28:], payload)
	return b
}

// listenGTPU binds a fake GTP-U peer on addr:2152 with SO_REUSEADDR so
// it coexists with the UPF's 0.0.0.0:2152 socket (which also sets it).
func listenGTPU(t *testing.T, addr string) *net.UDPConn {
	t.Helper()
	lc := net.ListenConfig{Control: func(_, _ string, c syscall.RawConn) error {
		var serr error
		if err := c.Control(func(fd uintptr) {
			serr = syscall.SetsockoptInt(int(fd), syscall.SOL_SOCKET, syscall.SO_REUSEADDR, 1)
		}); err != nil {
			return err
		}
		return serr
	}}
	pc, err := lc.ListenPacket(context.Background(), "udp4", addr+":2152")
	if err != nil {
		t.Fatalf("bind fake GTP-U peer %s:2152: %v", addr, err)
	}
	return pc.(*net.UDPConn)
}

func recvGTPU(t *testing.T, conn *net.UDPConn, what string) []byte {
	t.Helper()
	_ = conn.SetReadDeadline(time.Now().Add(3 * time.Second))
	buf := make([]byte, 2048)
	n, _, err := conn.ReadFromUDP(buf)
	if err != nil {
		t.Fatalf("%s: no GTP-U packet within deadline: %v", what, err)
	}
	return buf[:n]
}

// TestN4_ULCL_Dataplane_Breakout — both ULCL fast-path legs with real
// packets through the real C dataplane.
func TestN4_ULCL_Dataplane_Breakout(t *testing.T) {
	if os.Getenv("UPF_EAL_EXTRA_ARGS") == "" {
		os.Setenv("UPF_EAL_EXTRA_ARGS", "--no-huge --file-prefix=upfulcl")
	}
	os.Setenv("UPF_MODE", "socket")
	os.Setenv("UPF_DPDK_MEM_MB", "256")

	// 1. Anchor UPF: real dataplane + PFCP server (same rig as
	//    TestN4_SMF_to_UPF).
	if err := upf.Default.Init(); err != nil {
		t.Skipf("skip: UPF dataplane init failed (need DPDK + --no-huge): %v", err)
	}
	defer upf.Default.Shutdown()

	srv, err := pfcp.NewTransport("127.0.0.1:0")
	if err != nil {
		t.Fatalf("UPF PFCP transport: %v", err)
	}
	defer srv.Close()
	_ = pfcp.NewHandler(srv, upf.NewManagerHook(upf.Bridge()))

	cli, err := New(Config{
		UPFAddr:        srv.LocalAddr().String(),
		NodeID:         "127.0.0.1",
		RequestTimeout: 5 * time.Second,
	})
	if err != nil {
		t.Fatalf("n4.New: %v", err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	if err := cli.Start(ctx); err != nil {
		t.Fatalf("N4 association setup: %v", err)
	}
	defer cli.Stop(ctx)

	// 2. Fake peers on distinct loopback addresses, real port 2152.
	gnbIP := netip.MustParseAddr("127.0.0.101")
	psaIP := netip.MustParseAddr("127.0.0.102")
	gnb := listenGTPU(t, gnbIP.String())
	defer gnb.Close()
	psa2 := listenGTPU(t, psaIP.String())
	defer psa2.Close()

	// 3. Session on the anchor; DL activated toward the fake gNB.
	ueIP := netip.MustParseAddr("10.45.0.9")
	const gnbTEID = 0x5678
	res, err := cli.EstablishSession(ctx, EstablishParams{
		DefaultQFI:   1,
		CPSEID:       0x00AA_0001,
		SUPI:         "imsi-001010000000077",
		PDUSessionID: 5,
		UEIP:         ueIP,
		DNN:          "internet",
	})
	if err != nil {
		t.Fatalf("N4 session establishment: %v", err)
	}
	if err := cli.ActivateDownlink(ctx, res.UPSEID, gnbIP, gnbTEID); err != nil {
		t.Fatalf("N4 downlink activation: %v", err)
	}

	// 4. ULCL insertion on the anchor (§5.17.2 steps 1+3; the PSA2
	//    session itself lives on the fake peer, which only needs to
	//    receive). PSA2's N9 endpoint = fake socket + fabricated TEID.
	const psaN9TEID = 0xBEEF
	anchorN9TEID, _, err := cli.CreateULCLDownlink(ctx, res.UPSEID, 301, "internet", 0, netip.Addr{})
	if err != nil {
		t.Fatalf("CreateULCLDownlink: %v", err)
	}
	if err := cli.CreateULCLUplink(ctx, res.UPSEID, 300, 16, 100, "internet",
		[]string{"permit in ip from any to 10.60.7.0/24"}, psaN9TEID, psaIP); err != nil {
		t.Fatalf("CreateULCLUplink: %v", err)
	}

	upfN3 := &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: 2152}
	tx, err := net.DialUDP("udp4", nil, upfN3)
	if err != nil {
		t.Fatalf("dial UPF N3: %v", err)
	}
	defer tx.Close()

	// ── Leg 1: UL breakout. UE → 10.60.7.5 matches the breakout SDF;
	// the UL FAR's Outer Header Creation must GTP-U-encap toward PSA2
	// (previously: written to TUN, never reaching the edge). ──
	innerUL := ipv4UDP(ueIP, netip.MustParseAddr("10.60.7.5"), 40000, 8080,
		[]byte("edge-bound"))
	if _, err := tx.Write(gtpuEncap(res.N3TEID, 9, innerUL)); err != nil {
		t.Fatalf("send UL GTP-U: %v", err)
	}
	pkt := recvGTPU(t, psa2, "PSA2 (breakout leg)")
	teid, qfi, inner := gtpuParse(t, pkt)
	if teid != psaN9TEID {
		t.Fatalf("breakout TEID = %#x, want PSA2 N9 %#x", teid, psaN9TEID)
	}
	if qfi != 9 {
		t.Fatalf("breakout QFI = %d, want 9 (flow QFI preserved across N9)", qfi)
	}
	if string(inner[28:]) != "edge-bound" {
		t.Fatalf("breakout inner payload = %q, want %q", inner[28:], "edge-bound")
	}
	t.Logf("leg 1 OK: N3 → UL classify → FAR OHC → PSA2 N9 (TEID %#x QFI %d)", teid, qfi)

	// ── Leg 2: N9 return. PSA2 → anchor on the CORE-source demux key;
	// the direction flag must route it through the DL pipeline and out
	// the session DL FAR toward the gNB (previously: classified UL,
	// matched nothing, dropped). ──
	innerDL := ipv4UDP(netip.MustParseAddr("10.60.7.5"), ueIP, 8080, 40000,
		[]byte("edge-return"))
	if _, err := tx.Write(gtpuEncap(anchorN9TEID, 0, innerDL)); err != nil {
		t.Fatalf("send N9 GTP-U: %v", err)
	}
	pkt = recvGTPU(t, gnb, "gNB (return leg)")
	teid, _, inner = gtpuParse(t, pkt)
	if teid != gnbTEID {
		t.Fatalf("return-leg TEID = %#x, want gNB %#x", teid, gnbTEID)
	}
	if string(inner[28:]) != "edge-return" {
		t.Fatalf("return-leg inner payload = %q, want %q", inner[28:], "edge-return")
	}
	t.Logf("leg 2 OK: N9 (dir=DL) → DL classify → session DL FAR → gNB (TEID %#x)", teid)

	// 5. Teardown.
	if err := cli.DeleteSession(ctx, res.UPSEID); err != nil {
		t.Fatalf("N4 session deletion: %v", err)
	}
}
