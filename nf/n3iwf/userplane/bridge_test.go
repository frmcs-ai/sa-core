// Copyright (c) 2026 MakeMyTechnology. All rights reserved.

package userplane

import (
	"bytes"
	"crypto/rand"
	"encoding/binary"
	"testing"

	"github.com/makemytechnology/mmt-studio-core/nf/n3iwf/esp"
	"github.com/makemytechnology/mmt-studio-core/nf/n3iwf/gtpu"
)

// freshKeyPair returns four random keys representing one direction's
// ChildSAKeys layout: (SK_ei, SK_ai, SK_er, SK_ar).
func freshKeyPair(t *testing.T) (sei, sai, ser, sar []byte) {
	t.Helper()
	sei = make([]byte, 32)
	sai = make([]byte, 32)
	ser = make([]byte, 32)
	sar = make([]byte, 32)
	for _, k := range [][]byte{sei, sai, ser, sar} {
		if _, err := rand.Read(k); err != nil {
			t.Fatal(err)
		}
	}
	return
}

// fakeIPv4 builds a synthetic IPv4 packet (just bytes — bridge
// doesn't parse it beyond the version nibble).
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

func TestBridge_NWuToN3_RoundTrip(t *testing.T) {
	sei, sai, ser, sar := freshKeyPair(t)

	// N3IWF side: decaps with (SK_ei, SK_ai), encaps with (SK_er, SK_ar)
	// per RFC 7296 §2.17 ("'i' suffixed keys are used for traffic the
	// initiator sends" — UE is the initiator).
	bridge, err := NewBridge(
		0xAAAA0001, 0xBBBB0001,
		sei, sai, ser, sar,
		0x11111111, 0x22222222,
	)
	if err != nil {
		t.Fatalf("NewBridge: %v", err)
	}

	// Build a UE-side encap SA matching the N3IWF's decap SA.
	ueOut, err := esp.NewSA(0xAAAA0001, sei, sai)
	if err != nil {
		t.Fatal(err)
	}
	inner := fakeIPv4(80)
	espPkt, err := ueOut.Encap(inner, esp.NextHdrIPv4)
	if err != nil {
		t.Fatal(err)
	}

	// Bridge unwraps ESP and re-wraps as GTP-U.
	gpdu, err := bridge.HandleNWu(espPkt)
	if err != nil {
		t.Fatalf("HandleNWu: %v", err)
	}

	hdr, tpdu, err := gtpu.DecodeGPDU(gpdu)
	if err != nil {
		t.Fatalf("DecodeGPDU: %v", err)
	}
	if hdr.TEID != 0x11111111 {
		t.Errorf("outbound TEID = %x, want %x (bridge TEIDUp)", hdr.TEID, 0x11111111)
	}
	if !bytes.Equal(tpdu, inner) {
		t.Errorf("T-PDU mismatch — bridge dropped or mutated inner IP packet")
	}
}

func TestBridge_N3ToNWu_RoundTrip(t *testing.T) {
	sei, sai, ser, sar := freshKeyPair(t)
	bridge, err := NewBridge(
		0xAAAA0002, 0xBBBB0002,
		sei, sai, ser, sar,
		0x33333333, 0x44444444,
	)
	if err != nil {
		t.Fatal(err)
	}

	// UPF wraps an inner IP packet for our TEIDDown.
	inner := fakeIPv4(120)
	gpdu, err := gtpu.EncapGPDU(0x44444444, inner)
	if err != nil {
		t.Fatal(err)
	}

	espPkt, err := bridge.HandleN3(gpdu)
	if err != nil {
		t.Fatalf("HandleN3: %v", err)
	}

	// UE-side decap: matches the N3IWF's outbound (SK_er, SK_ar).
	ueIn, err := esp.NewSA(0xBBBB0002, ser, sar)
	if err != nil {
		t.Fatal(err)
	}
	got, nh, err := ueIn.Decap(espPkt)
	if err != nil {
		t.Fatalf("UE-side ESP decap: %v", err)
	}
	if nh != esp.NextHdrIPv4 {
		t.Errorf("nextHdr = %d, want %d (IPv4 — bridge should peek the IP version nibble)",
			nh, esp.NextHdrIPv4)
	}
	if !bytes.Equal(got, inner) {
		t.Error("inner IP packet round-trip mismatch")
	}
}

func TestBridge_HandleN3_RejectsWrongTEID(t *testing.T) {
	sei, sai, ser, sar := freshKeyPair(t)
	bridge, _ := NewBridge(
		0xAAAA0003, 0xBBBB0003,
		sei, sai, ser, sar,
		1, 0xCAFEBABE, // TEIDDown=0xCAFEBABE
	)
	// Build a G-PDU on the WRONG inbound TEID.
	bad, _ := gtpu.EncapGPDU(0xDEADDEAD, fakeIPv4(8))
	if _, err := bridge.HandleN3(bad); err == nil {
		t.Fatal("HandleN3 accepted a G-PDU on a foreign TEID — must reject")
	}
}

func TestBridge_HandleN3_DetectsIPv6(t *testing.T) {
	sei, sai, ser, sar := freshKeyPair(t)
	bridge, _ := NewBridge(
		1, 2, sei, sai, ser, sar,
		3, 4,
	)
	// Synthesise a minimal IPv6 packet — first nibble of byte 0 = 6.
	v6 := make([]byte, 40)
	v6[0] = 0x60
	gpdu, _ := gtpu.EncapGPDU(4, v6)

	espPkt, err := bridge.HandleN3(gpdu)
	if err != nil {
		t.Fatalf("HandleN3 v6: %v", err)
	}
	ueIn, _ := esp.NewSA(2, ser, sar)
	_, nh, err := ueIn.Decap(espPkt)
	if err != nil {
		t.Fatalf("UE decap: %v", err)
	}
	if nh != esp.NextHdrIPv6 {
		t.Errorf("nextHdr = %d, want %d (IPv6 — bridge should detect from version nibble)",
			nh, esp.NextHdrIPv6)
	}
}
