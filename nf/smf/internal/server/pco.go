// Copyright (c) 2026 MakeMyTechnology. All rights reserved.

// Extended Protocol Configuration Options (ePCO) assembly for the PDU
// SESSION ESTABLISHMENT ACCEPT — TS 24.501 §9.11.4.1 carries the
// ePCO IE whose payload uses the TS 24.008 §10.5.6.3 / §10.5.6.3A
// configuration-options format. The SMF uses it to hand the UE the
// IMS entry point (P-CSCF address) so an IMS/MCX UE can register and
// place MCPTT calls on the IMS DNN (TS 23.228; TS 23.501 §5.16.3.10
// "P-CSCF discovery"). This is the network-side half of the FRMCS MC
// chain the AF/PCF/SMF QoS work already covers.
package server

import "net/netip"

// ePCO container identifiers (TS 24.008 Table 10.5.154, network → MS).
const (
	pcoContainerPCSCFIPv4 = 0x0001 // P-CSCF IPv4 Address
	pcoContainerDNSIPv4   = 0x000D // DNS Server IPv4 Address
)

// pcoConfigProtocol is the first octet of the options list: bit 8 = 1
// (extension), configuration protocol = 000b "PPP for use with IP PDP
// type or IP PDN type" (TS 24.008 §10.5.6.3, octet 3).
const pcoConfigProtocol = 0x80

// buildIMSePCO renders the ePCO IE payload advertising each P-CSCF
// (and optionally DNS) IPv4 address as its own container (TS 24.008
// §10.5.6.3A). Returns nil when no address is given — the caller then
// omits the ePCO IE entirely, keeping non-IMS establishments
// byte-identical.
//
// Layout: [config-protocol octet] then, per address,
//
//	container id (2 octets, big-endian) | length (1 octet) | IPv4 (4 octets)
func buildIMSePCO(pcscf, dns []netip.Addr) []byte {
	var containers []byte
	containers = appendV4Containers(containers, pcoContainerPCSCFIPv4, pcscf)
	containers = appendV4Containers(containers, pcoContainerDNSIPv4, dns)
	if len(containers) == 0 {
		return nil // no IPv4 container to advertise — omit the ePCO IE
	}
	return append([]byte{pcoConfigProtocol}, containers...)
}

// appendV4Containers appends one container per IPv4 address. Non-IPv4
// (or unmapped) addresses are skipped — a container carries exactly a
// 4-octet address.
func appendV4Containers(out []byte, containerID uint16, addrs []netip.Addr) []byte {
	for _, a := range addrs {
		if !a.Is4() {
			continue
		}
		v4 := a.As4()
		out = append(out,
			byte(containerID>>8), byte(containerID), // container id
			4,                          // length
			v4[0], v4[1], v4[2], v4[3]) // IPv4 address
	}
	return out
}
