// Copyright (c) 2026 MakeMyTechnology. All rights reserved.

package esp

import (
	"bytes"
	"crypto/rand"
	"encoding/binary"
	"testing"
)

// freshKeys returns a random AES-256 + HMAC-SHA-256 key pair.
func freshKeys(t *testing.T) (encr, integ []byte) {
	t.Helper()
	encr = make([]byte, 32)
	integ = make([]byte, 32)
	if _, err := rand.Read(encr); err != nil {
		t.Fatal(err)
	}
	if _, err := rand.Read(integ); err != nil {
		t.Fatal(err)
	}
	return
}

// fakeIPv4 returns a synthetic minimal-IPv4 packet (just bytes). The
// ESP layer doesn't parse it — only encap/decap it.
func fakeIPv4(payloadLen int) []byte {
	pkt := make([]byte, 20+payloadLen)
	pkt[0] = 0x45 // IPv4 + IHL=5
	binary.BigEndian.PutUint16(pkt[2:4], uint16(20+payloadLen))
	pkt[8] = 64 // TTL
	pkt[9] = 17 // UDP
	for i := 20; i < len(pkt); i++ {
		pkt[i] = byte(i)
	}
	return pkt
}

func TestEncapDecap_RoundTrip_IPv4(t *testing.T) {
	encr, integ := freshKeys(t)
	out, err := NewSA(0xDEADBEEF, encr, integ)
	if err != nil {
		t.Fatalf("NewSA out: %v", err)
	}
	in, err := NewSA(0xDEADBEEF, encr, integ)
	if err != nil {
		t.Fatalf("NewSA in: %v", err)
	}

	for _, n := range []int{1, 16, 17, 100, 1400} {
		inner := fakeIPv4(n)
		pkt, err := out.Encap(inner, NextHdrIPv4)
		if err != nil {
			t.Fatalf("Encap len=%d: %v", n, err)
		}
		// Smallest packet has at least header+IV+1 block+ICV.
		minLen := HeaderLen + IVLen + 16 + ICVLen
		if len(pkt) < minLen {
			t.Errorf("Encap output too short: got %d, want >= %d", len(pkt), minLen)
		}
		recovered, nh, err := in.Decap(pkt)
		if err != nil {
			t.Fatalf("Decap len=%d: %v", n, err)
		}
		if nh != NextHdrIPv4 {
			t.Errorf("NextHdr = %d, want %d (IPv4)", nh, NextHdrIPv4)
		}
		if !bytes.Equal(recovered, inner) {
			t.Errorf("inner payload mismatch after round-trip (len=%d)", n)
		}
	}
}

func TestDecap_TamperedICV_Rejected(t *testing.T) {
	encr, integ := freshKeys(t)
	out, _ := NewSA(0x12345678, encr, integ)
	in, _ := NewSA(0x12345678, encr, integ)

	pkt, err := out.Encap(fakeIPv4(64), NextHdrIPv4)
	if err != nil {
		t.Fatal(err)
	}
	// Flip the last ICV byte — RFC 4303 §3.4.4 says we MUST discard.
	pkt[len(pkt)-1] ^= 0xFF
	_, _, err = in.Decap(pkt)
	if err == nil {
		t.Fatal("Decap accepted a packet with corrupted ICV (RFC 4303 §3.4.4 violation)")
	}
}

func TestDecap_WrongSPI_Rejected(t *testing.T) {
	encr, integ := freshKeys(t)
	out, _ := NewSA(0xAAAA0000, encr, integ)
	in, _ := NewSA(0xBBBB0000, encr, integ) // different SPI
	pkt, err := out.Encap(fakeIPv4(32), NextHdrIPv4)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := in.Decap(pkt); err == nil {
		t.Fatal("Decap accepted packet whose SPI doesn't match the SA")
	}
}

func TestDecap_Replay_Rejected(t *testing.T) {
	encr, integ := freshKeys(t)
	out, _ := NewSA(0xCAFEBABE, encr, integ)
	in, _ := NewSA(0xCAFEBABE, encr, integ)

	pkt, _ := out.Encap(fakeIPv4(50), NextHdrIPv4)
	if _, _, err := in.Decap(pkt); err != nil {
		t.Fatalf("first Decap: %v", err)
	}
	// Replay the SAME bytes — RFC 4303 §3.4.3 anti-replay.
	if _, _, err := in.Decap(pkt); err == nil {
		t.Fatal("Decap accepted a replayed packet (RFC 4303 §3.4.3 violation)")
	}
}

func TestDecap_OutOfOrderInWindow_Accepted(t *testing.T) {
	encr, integ := freshKeys(t)
	out, _ := NewSA(0x11223344, encr, integ)
	in, _ := NewSA(0x11223344, encr, integ)

	// Encap 5 packets in sequence.
	pkts := make([][]byte, 5)
	for i := range pkts {
		p, err := out.Encap(fakeIPv4(40), NextHdrIPv4)
		if err != nil {
			t.Fatal(err)
		}
		pkts[i] = p
	}

	// Deliver in reverse order — all should pass §3.4.3 (within window).
	for i := len(pkts) - 1; i >= 0; i-- {
		if _, _, err := in.Decap(pkts[i]); err != nil {
			t.Errorf("packet %d (reverse delivery) rejected: %v", i, err)
		}
	}
}

func TestDecap_BeyondWindow_Rejected(t *testing.T) {
	encr, integ := freshKeys(t)
	out, _ := NewSA(0x55556666, encr, integ)
	in, _ := NewSA(0x55556666, encr, integ)

	// Force seq number to advance way past the window (default 64).
	out.SeqOut = 200
	_, err := out.Encap(fakeIPv4(20), NextHdrIPv4)
	if err != nil {
		t.Fatal(err)
	}
	// Build a packet with a much earlier seq; decap should reject.
	out.SeqOut = 0 // wraps the next encap
	earlierPkt, _ := out.Encap(fakeIPv4(20), NextHdrIPv4)

	// Receiver sees the high-seq packet first.
	out.SeqOut = 200
	hi, _ := out.Encap(fakeIPv4(20), NextHdrIPv4)
	if _, _, err := in.Decap(hi); err != nil {
		t.Fatalf("hi-seq decap: %v", err)
	}
	// Now the older packet is way outside the 64-pkt window.
	if _, _, err := in.Decap(earlierPkt); err == nil {
		t.Fatal("Decap accepted a packet outside the §3.4.3 anti-replay window")
	}
}

func TestEncap_RejectsMismatchedKeyLengths(t *testing.T) {
	cases := []struct {
		encr, integ int
	}{
		{16, 32}, // AES-128 not supported here
		{32, 20}, // SHA-1 key
		{32, 0},
	}
	for _, c := range cases {
		encr := make([]byte, c.encr)
		integ := make([]byte, c.integ)
		if _, err := NewSA(1, encr, integ); err == nil {
			t.Errorf("NewSA(encr=%d, integ=%d) accepted but spec wants AES-256 + HMAC-SHA-256",
				c.encr, c.integ)
		}
	}
}

func TestEncap_PadPattern_FollowsSpec(t *testing.T) {
	// White-box: encap a 1-byte payload, decap, and confirm round-trip
	// works — the pad pattern check inside Decap (§2.4) is what
	// verifies the encoder put the right bytes there.
	encr, integ := freshKeys(t)
	out, _ := NewSA(0x77777777, encr, integ)
	in, _ := NewSA(0x77777777, encr, integ)
	pkt, err := out.Encap([]byte{0xAB}, NextHdrIPv4)
	if err != nil {
		t.Fatal(err)
	}
	got, _, err := in.Decap(pkt)
	if err != nil {
		t.Fatalf("Decap: %v", err)
	}
	if !bytes.Equal(got, []byte{0xAB}) {
		t.Errorf("inner = %x, want AB", got)
	}
}

// TestEncap_KnownVector_CrossLanguage locks the wire bytes produced
// for a fixed (SPI, seq, encr_key, integ_key, IV, inner, next_hdr)
// tuple. The same constant is asserted by the Python tester at
// tests/test_esp_known_vector.py — any drift in either implementation
// fails the matching test on the other side, so AES-CBC + HMAC-SHA-
// 256-128 wire layout stays interoperable across Go ⇄ Python.
//
// If you need to update this hex (e.g. new IV-handling rules), update
// it in BOTH places. To regenerate, run the Python helper:
//
//	cd ~/work/mmt_studio_core_tester && \
//	  .venv/bin/python -c 'from src.protocol import esp; \
//	    sa = esp.SA(spi=0xCAFEBABE, encr_key=b"\x42"*32, integ_key=b"\x99"*32); \
//	    print(sa._encap_deterministic(b"5G interop test.", esp.NEXT_HDR_IPV4, b"\xAA"*16, 1).hex())'
func TestEncap_KnownVector_CrossLanguage(t *testing.T) {
	encrKey := bytes.Repeat([]byte{0x42}, 32)
	integKey := bytes.Repeat([]byte{0x99}, 32)
	iv := bytes.Repeat([]byte{0xAA}, 16)
	inner := []byte("5G interop test.") // 16 octets — exercises §2.4 padding

	sa, err := NewSA(0xCAFEBABE, encrKey, integKey)
	if err != nil {
		t.Fatalf("NewSA: %v", err)
	}
	got, err := sa.encapWithIV(inner, NextHdrIPv4, iv, 1)
	if err != nil {
		t.Fatalf("encapWithIV: %v", err)
	}

	// Locked vector — must match Python tester byte-for-byte.
	const wantHex = "" +
		"cafebabe00000001" + // SPI | Seq
		"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa" + // IV (16)
		"2d6fbc689c511bda2d91bddc96b2c752" + // CT block 1 (16)
		"6d18639deb997131dce3141a3f6671ec" + // CT block 2 (16)
		"009b69ec003407fc5a322088a05bef49" //   ICV (16)
	want := mustHex(t, wantHex)
	if !bytes.Equal(got, want) {
		t.Errorf("ESP wire bytes drifted from Python reference vector:\n  got:  %x\n  want: %x", got, want)
	}

	// Round-trip check on top — proves the bytes also decap cleanly.
	rx, err := NewSA(0xCAFEBABE, encrKey, integKey)
	if err != nil {
		t.Fatalf("NewSA(rx): %v", err)
	}
	out, nh, err := rx.Decap(got)
	if err != nil {
		t.Fatalf("Decap: %v", err)
	}
	if !bytes.Equal(out, inner) {
		t.Errorf("decap inner = %x, want %x", out, inner)
	}
	if nh != NextHdrIPv4 {
		t.Errorf("decap next_hdr = %d, want %d", nh, NextHdrIPv4)
	}
}

func mustHex(t *testing.T, s string) []byte {
	t.Helper()
	out := make([]byte, len(s)/2)
	for i := 0; i < len(s); i += 2 {
		var b byte
		for _, c := range s[i : i+2] {
			b <<= 4
			switch {
			case c >= '0' && c <= '9':
				b |= byte(c - '0')
			case c >= 'a' && c <= 'f':
				b |= byte(c - 'a' + 10)
			case c >= 'A' && c <= 'F':
				b |= byte(c - 'A' + 10)
			default:
				t.Fatalf("mustHex: bad char %q in %q", c, s)
			}
		}
		out[i/2] = b
	}
	return out
}
