// Copyright (c) 2026 MakeMyTechnology. All rights reserved.

// P-CSCF discovery ePCO (TS 24.501 §9.11.4.1 / TS 24.008 §10.5.6.3A):
// the establishment Accept carries the IMS entry point for an IMS/MCX
// DNN, and stays byte-identical when no P-CSCF is configured.
package server

import (
	"bytes"
	"net/netip"
	"testing"

	nas "github.com/makemytechnology/mmt-studio-core/codecs/gen/nas"
	common "github.com/makemytechnology/mmt-studio-core/codecs/gen/sbi/common"
)

func TestBuildIMSePCO(t *testing.T) {
	// No addresses ⇒ no ePCO (Accept unchanged for non-IMS DNNs).
	if got := buildIMSePCO(nil, nil); got != nil {
		t.Fatalf("buildIMSePCO(nil,nil) = %x, want nil", got)
	}

	// Two P-CSCF addresses ⇒ config-protocol octet + two 0x0001
	// containers, each length 4 with the IPv4 bytes.
	pcscf := []netip.Addr{
		netip.MustParseAddr("192.168.10.5"),
		netip.MustParseAddr("192.168.10.6"),
	}
	got := buildIMSePCO(pcscf, nil)
	want := []byte{
		0x80,                              // configuration protocol (ext=1, proto=000b)
		0x00, 0x01, 0x04, 192, 168, 10, 5, // P-CSCF #1
		0x00, 0x01, 0x04, 192, 168, 10, 6, // P-CSCF #2
	}
	if !bytes.Equal(got, want) {
		t.Fatalf("ePCO =\n %x\nwant\n %x", got, want)
	}

	// IPv6 P-CSCF is skipped (this container carries a 4-octet v4).
	v6 := []netip.Addr{netip.MustParseAddr("2001:db8::1")}
	if got := buildIMSePCO(v6, nil); got != nil {
		t.Fatalf("IPv6-only ePCO = %x, want nil (no v4 container)", got)
	}

	// A DNS address rides its own 0x000D container after the P-CSCF one.
	got = buildIMSePCO(pcscf[:1], []netip.Addr{netip.MustParseAddr("8.8.8.8")})
	want = []byte{
		0x80,
		0x00, 0x01, 0x04, 192, 168, 10, 5, // P-CSCF
		0x00, 0x0D, 0x04, 8, 8, 8, 8, // DNS
	}
	if !bytes.Equal(got, want) {
		t.Fatalf("ePCO+DNS =\n %x\nwant\n %x", got, want)
	}
}

// TestEstablishmentAccept_CarriesPCSCF — an IMS-DNN establishment
// emits the ePCO IE, and its decoded value round-trips to the P-CSCF
// container bytes.
func TestEstablishmentAccept_CarriesPCSCF(t *testing.T) {
	ueIP := netip.MustParseAddr("10.45.0.1")
	pcscf := []netip.Addr{netip.MustParseAddr("192.168.10.5")}
	sd := "010203"
	raw, err := buildEstablishmentAccept(5, 1, ueIP, "200 Mbps", "1 Gbps", "ims",
		&common.Snssai{Sst: 1, Sd: &sd}, nil, nil, pcscf, 1)
	if err != nil {
		t.Fatalf("buildEstablishmentAccept: %v", err)
	}
	// raw[0..3] = EPD, PDU session id, PTI, message type; body follows.
	var msg nas.PDUSessionEstablishmentAccept
	if err := msg.Decode(raw[4:]); err != nil {
		t.Fatalf("decode Accept: %v", err)
	}
	if msg.ExtendedProtocolConfigurationOptions == nil {
		t.Fatalf("IMS establishment must carry the ePCO IE (P-CSCF discovery)")
	}
	want := []byte{0x80, 0x00, 0x01, 0x04, 192, 168, 10, 5}
	if !bytes.Equal(msg.ExtendedProtocolConfigurationOptions.Value, want) {
		t.Fatalf("ePCO value =\n %x\nwant\n %x", msg.ExtendedProtocolConfigurationOptions.Value, want)
	}
}
