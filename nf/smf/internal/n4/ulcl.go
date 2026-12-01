// Copyright (c) 2026 MakeMyTechnology. All rights reserved.

// ULCL (Uplink Classifier) N4 procedures — TS 23.501 §5.6.4.2 "Usage
// of an UL Classifier for a PDU Session" enforced with the generic
// PFCP primitives of TS 29.244 §5.17.2 (Uplink Classifier and
// Branching Point):
//
//	"The SMF may insert an Uplink Classifier ... during a PDU session
//	establishment or modification, by provisioning: two or more UL
//	PDRs, with the appropriate Packet Detection Information, and with
//	corresponding FARs to route the uplink traffic flows towards the
//	appropriate PDU Session Anchors; two or more DL PDRs ... to route
//	the downlink traffic flows on the tunnel towards the UE."
//
// Deployment shape (TS 29.244 §5.17.2 NOTE 2: "A UPF acting as an
// Uplink Classifier ... can also behave as a PDU Session Anchor"):
// the session's anchor UPF becomes the collapsed ULCL + PSA1 — its
// default UL PDR/FAR (→ central N6) is untouched — and a second,
// per-DNAI local UPF (PSA2) gets its own PFCP session:
//
//	gNB ──N3──▶ anchor UPF (ULCL+PSA1) ──N6──▶ central DN
//	                 │      ▲
//	   breakout UL PDR│      │DL PDR (from PSA2's N9 tunnel → FAR 2)
//	                 ▼      │
//	            local UPF (PSA2) ──N6──▶ local DN (DNAI)
//
// Three N4 interactions insert the classifier:
//
//  1. CreateULCLDownlink   — Session Modification on the anchor:
//     Create PDR (source CORE, F-TEID CH=1) so the anchor allocates
//     the N9 tunnel endpoint PSA2's downlink will target; the PDR
//     forwards through the session's existing FAR 2 (the gNB-facing
//     DL FAR), so buffering / paging / AN-release state is shared
//     with the central DL path.
//  2. EstablishLocalPSA    — Session Establishment on the local UPF:
//     UL PDR (source ACCESS, F-TEID CH=1 — PSA2 allocates its N9
//     endpoint) → FAR to the local N6; DL PDR (UE IP) → FAR with
//     Outer Header Creation toward the anchor's N9 F-TEID from 1.
//  3. CreateULCLUplink     — Session Modification on the anchor:
//     Create PDR (source ACCESS, the PCC rule's SDF filters at the
//     rule's precedence) → new FAR with Outer Header Creation
//     (TS 29.244 §8.2.56) toward PSA2's N9 F-TEID from 2.
//
// Removal mirrors §5.17.2: "The SMF may remove an Uplink Classifier
// ... by removing the UL ... and DL PDRs that were setup for the
// traffic to/from the PDU Session Anchor(s) to be removed"
// (RemoveULCL on the anchor + Session Deletion on the local PSA).
package n4

import (
	"fmt"
	"net"
	"net/netip"
	"strconv"

	"context"

	pfcp "github.com/makemytechnology/mmt-studio-core/codecs/gen/pfcp"
	"github.com/makemytechnology/pfcpgen/pkg/runtime"
)

// CreateULCLDownlink installs the anchor-side DL PDR for the traffic
// coming back from a local PSA over N9 (TS 29.244 §5.17.2: "two or
// more DL PDRs (for the traffic coming from the different PDU session
// anchors)"). The PDI F-TEID uses CHOOSE (CH=1, §8.2.3) so the anchor
// allocates the N9 tunnel endpoint — or the CP-provided (n9TEID,
// n9Addr) on the recovery path, preserving the endpoint PSA2 already
// targets. The PDR references the session's existing DL FAR 2, so the
// PSA2 traffic follows the same gNB tunnel / buffering state as the
// central anchor's. Returns the N9 F-TEID.
func (c *Client) CreateULCLDownlink(ctx context.Context, upSEID uint64, pdrID uint16, dnn string, n9TEID uint32, n9Addr netip.Addr) (uint32, netip.Addr, error) {
	fteid := &pfcp.FTEID{CH: true}
	if n9TEID != 0 {
		f := &pfcp.FTEID{TEID: n9TEID}
		if n9Addr.Is4() {
			a4 := n9Addr.As4()
			f.IPv4 = net.IP(a4[:])
		}
		fteid = f
	}
	req := &pfcp.SessionModificationRequest{
		SEID:           upSEID,
		SequenceNumber: c.nextSeq(),
		CreatePDR: []pfcp.CreatePDR{{
			PDRID:      pfcp.PacketDetectionRuleID{Value: pdrID},
			Precedence: pfcp.Precedence{Value: 255},
			PDI: pfcp.PDI{
				// §8.2.10 Source Interface CORE — N9 ingress from the
				// local PSA is core-side traffic heading to the UE.
				SourceInterface: pfcp.SourceInterface{Value: pfcp.SourceInterfaceCore},
				FTEID:           fteid,
				NetworkInstance: &pfcp.NetworkInstance{Value: []byte(dnn)},
			},
			OuterHeaderRemoval: &pfcp.OuterHeaderRemoval{Value: []byte{0}}, // GTP-U/UDP/IPv4
			FARID:              &pfcp.FARID{Value: 2},                      // session DL FAR (gNB tunnel / buffer state)
		}},
	}
	raw, err := req.Encode()
	if err != nil {
		return 0, netip.Addr{}, fmt.Errorf("n4: encode ulcl downlink modification: %w", err)
	}
	resp, err := c.exchange(ctx, raw, req.SequenceNumber)
	if err != nil {
		return 0, netip.Addr{}, err
	}
	mr, ok := resp.(*pfcp.SessionModificationResponse)
	if !ok {
		return 0, netip.Addr{}, fmt.Errorf("n4: ulcl downlink modification: unexpected response %T", resp)
	}
	if mr.Cause.Value != pfcp.CauseRequestAccepted {
		return 0, netip.Addr{}, fmt.Errorf("n4: ulcl downlink modification rejected: cause %d", mr.Cause.Value)
	}
	for _, cp := range mr.CreatedPDR {
		if cp.PDRID.Value == pdrID && cp.FTEID != nil {
			var addr netip.Addr
			if v4 := cp.FTEID.IPv4.To4(); v4 != nil {
				addr = netip.AddrFrom4([4]byte(v4))
			}
			return cp.FTEID.TEID, addr, nil
		}
	}
	if n9TEID != 0 {
		// CP-provided F-TEID (CH=0): §7.5.3.2 returns a Created PDR
		// F-TEID only for UP-function allocation — the endpoint is the
		// one we asked for.
		return n9TEID, n9Addr, nil
	}
	return 0, netip.Addr{}, fmt.Errorf("n4: ulcl downlink modification: no Created PDR F-TEID for PDR %d", pdrID)
}

// CreateULCLUplink installs the anchor-side breakout leg (TS 29.244
// §5.17.2 UL PDR + FAR): a Create FAR with Outer Header Creation
// (§8.2.56) toward the local PSA's N9 F-TEID, and a Create PDR
// matching the PCC rule's SDF filters (§8.2.5) at the rule's
// precedence — evaluated before the session's default UL PDR
// (precedence 255) so matching traffic breaks out while everything
// else keeps flowing to the central anchor.
func (c *Client) CreateULCLUplink(ctx context.Context, upSEID uint64, pdrID uint16, farID uint32, precedence uint32, dnn string, flowDescs []string, psaTEID uint32, psaAddr netip.Addr) error {
	sdf := make([]pfcp.SDFFilter, 0, len(flowDescs))
	for _, d := range flowDescs {
		sdf = append(sdf, pfcp.SDFFilter{FlowDescription: d})
	}
	a4 := psaAddr.As4()
	req := &pfcp.SessionModificationRequest{
		SEID:           upSEID,
		SequenceNumber: c.nextSeq(),
		CreateFAR: []pfcp.CreateFAR{{
			FARID:       pfcp.FARID{Value: farID},
			ApplyAction: pfcp.ApplyAction{FORW: 1},
			ForwardingParameters: &pfcp.ForwardingParameters{
				// §8.2.24 Destination Interface CORE — the breakout
				// leaves this UP function core-side (N9 toward PSA2).
				DestinationInterface: pfcp.DestinationInterface{Value: pfcp.DestinationInterfaceCore},
				OuterHeaderCreation: &pfcp.OuterHeaderCreation{
					Description: runtime.OHCDescGTPUUDPIPv4,
					TEID:        psaTEID,
					IPv4:        net.IP(a4[:]),
				},
			},
		}},
		CreatePDR: []pfcp.CreatePDR{{
			PDRID:      pfcp.PacketDetectionRuleID{Value: pdrID},
			Precedence: pfcp.Precedence{Value: precedence},
			PDI: pfcp.PDI{
				SourceInterface: pfcp.SourceInterface{Value: pfcp.SourceInterfaceAccess},
				NetworkInstance: &pfcp.NetworkInstance{Value: []byte(dnn)},
				SDFFilter:       sdf,
			},
			OuterHeaderRemoval: &pfcp.OuterHeaderRemoval{Value: []byte{0}}, // GTP-U/UDP/IPv4
			FARID:              &pfcp.FARID{Value: farID},
		}},
	}
	raw, err := req.Encode()
	if err != nil {
		return fmt.Errorf("n4: encode ulcl uplink modification: %w", err)
	}
	resp, err := c.exchange(ctx, raw, req.SequenceNumber)
	if err != nil {
		return err
	}
	mr, ok := resp.(*pfcp.SessionModificationResponse)
	if !ok {
		return fmt.Errorf("n4: ulcl uplink modification: unexpected response %T", resp)
	}
	if mr.Cause.Value != pfcp.CauseRequestAccepted {
		return fmt.Errorf("n4: ulcl uplink modification rejected: cause %d", mr.Cause.Value)
	}
	return nil
}

// RemoveULCL removes one classifier's anchor-side rules (TS 29.244
// §5.17.2: "by removing the UL ... and DL PDRs that were setup for
// the traffic to/from the PDU Session Anchor(s) to be removed" —
// Remove PDR §7.5.4.6 before Remove FAR §7.5.4.7). The session's
// default PDRs/FARs are untouched.
func (c *Client) RemoveULCL(ctx context.Context, upSEID uint64, ulPDRID, dlPDRID uint16, farID uint32) error {
	req := &pfcp.SessionModificationRequest{
		SEID:           upSEID,
		SequenceNumber: c.nextSeq(),
		RemovePDR: []pfcp.RemovePDR{
			{PDRID: pfcp.PacketDetectionRuleID{Value: ulPDRID}},
			{PDRID: pfcp.PacketDetectionRuleID{Value: dlPDRID}},
		},
		RemoveFAR: []pfcp.RemoveFAR{
			{FARID: pfcp.FARID{Value: farID}},
		},
	}
	raw, err := req.Encode()
	if err != nil {
		return fmt.Errorf("n4: encode ulcl removal: %w", err)
	}
	resp, err := c.exchange(ctx, raw, req.SequenceNumber)
	if err != nil {
		return err
	}
	mr, ok := resp.(*pfcp.SessionModificationResponse)
	if !ok {
		return fmt.Errorf("n4: ulcl removal: unexpected response %T", resp)
	}
	if mr.Cause.Value != pfcp.CauseRequestAccepted {
		return fmt.Errorf("n4: ulcl removal rejected: cause %d", mr.Cause.Value)
	}
	return nil
}

// LocalPSAParams carries everything EstablishLocalPSA needs to build
// the local anchor's TS 29.244 §7.5.2 Session Establishment Request.
type LocalPSAParams struct {
	CPSEID       uint64
	SUPI         string
	PDUSessionID int
	UEIP         netip.Addr
	// NetworkInstance is the local DN's network instance (the N6 leg
	// at the DNAI — TS 23.501 §5.6.4.2 "local access to the data
	// network").
	NetworkInstance string
	// ULCLTEID/ULCLAddr is the anchor's N9 tunnel endpoint (allocated
	// by CreateULCLDownlink) the local PSA's downlink FAR targets.
	ULCLTEID uint32
	ULCLAddr netip.Addr
	// N9TEID/N9Addr, when set, switch the UL PDR's PDI F-TEID from
	// CHOOSE to this CP-provided endpoint — the recovery path
	// re-creating the session on a restarted local UPF with the SAME
	// N9 endpoint the anchor's breakout FAR already targets.
	N9TEID uint32
	N9Addr netip.Addr
}

// LocalPSAResult carries the local UPF's answers: its F-SEID and the
// N9 F-TEID it chose for the uplink tunnel from the ULCL.
type LocalPSAResult struct {
	UPSEID uint64
	N9TEID uint32
	N9Addr netip.Addr
}

// EstablishLocalPSA installs the local-anchor (PSA2) PFCP session on
// a per-DNAI UPF (TS 23.501 §5.6.4.2, TS 29.244 §7.5.2):
//
//   - PDR 1 uplink:  ACCESS + F-TEID CHOOSE (the local UPF allocates
//     its N9 endpoint; CP-provided on recovery) — traffic from the
//     ULCL, decapsulated and forwarded by FAR 1 to the local N6.
//   - PDR 2 downlink: CORE + UE IP address (destination) on the local
//     network instance — FAR 2 forwards toward the anchor's N9
//     F-TEID with Outer Header Creation (§8.2.56); the anchor's DL
//     PDR (CreateULCLDownlink) carries it onto the gNB tunnel.
func (c *Client) EstablishLocalPSA(ctx context.Context, p LocalPSAParams) (LocalPSAResult, error) {
	ip4 := p.UEIP.As4()
	ulcl4 := p.ULCLAddr.As4()

	ulFTEID := &pfcp.FTEID{CH: true}
	if p.N9TEID != 0 {
		f := &pfcp.FTEID{TEID: p.N9TEID}
		if p.N9Addr.Is4() {
			a4 := p.N9Addr.As4()
			f.IPv4 = net.IP(a4[:])
		}
		ulFTEID = f
	}

	req := &pfcp.SessionEstablishmentRequest{
		SEID:           0, // establishment addresses the UPF node (§7.5.2.1)
		SequenceNumber: c.nextSeq(),
		NodeID:         c.nodeID(),
		CPFSEID:        c.cpFSEID(p.CPSEID),
		// §8.2.142 User ID — same (IMSI, PDU session id) key as the
		// anchor session: it is the SAME PDU session, anchored on a
		// second UP function (TS 23.501 §5.6.4.1).
		UserID: &pfcp.UserID{
			SUPI: imsiDigits(p.SUPI),
			NAI:  strconv.Itoa(p.PDUSessionID),
		},
		CreatePDR: []pfcp.CreatePDR{
			{
				PDRID:      pfcp.PacketDetectionRuleID{Value: 1},
				Precedence: pfcp.Precedence{Value: 255},
				PDI: pfcp.PDI{
					SourceInterface: pfcp.SourceInterface{Value: pfcp.SourceInterfaceAccess},
					FTEID:           ulFTEID,
					NetworkInstance: &pfcp.NetworkInstance{Value: []byte(p.NetworkInstance)},
				},
				OuterHeaderRemoval: &pfcp.OuterHeaderRemoval{Value: []byte{0}}, // GTP-U/UDP/IPv4
				FARID:              &pfcp.FARID{Value: 1},
			},
			{
				PDRID:      pfcp.PacketDetectionRuleID{Value: 2},
				Precedence: pfcp.Precedence{Value: 255},
				PDI: pfcp.PDI{
					SourceInterface: pfcp.SourceInterface{Value: pfcp.SourceInterfaceCore},
					UEIPAddress: []pfcp.UEIPAddress{{
						IPv4:                net.IP(ip4[:]),
						SourceOrDestination: true, // destination = downlink
					}},
					NetworkInstance: &pfcp.NetworkInstance{Value: []byte(p.NetworkInstance)},
				},
				FARID: &pfcp.FARID{Value: 2},
			},
		},
		CreateFAR: []pfcp.CreateFAR{
			{
				FARID:       pfcp.FARID{Value: 1},
				ApplyAction: pfcp.ApplyAction{FORW: 1},
				ForwardingParameters: &pfcp.ForwardingParameters{
					DestinationInterface: pfcp.DestinationInterface{Value: pfcp.DestinationInterfaceCore},
				},
			},
			{
				// Downlink toward the ULCL's N9 endpoint — known up
				// front (CreateULCLDownlink ran first), so no BUFF
				// transient.
				FARID:       pfcp.FARID{Value: 2},
				ApplyAction: pfcp.ApplyAction{FORW: 1},
				ForwardingParameters: &pfcp.ForwardingParameters{
					DestinationInterface: pfcp.DestinationInterface{Value: pfcp.DestinationInterfaceAccess},
					OuterHeaderCreation: &pfcp.OuterHeaderCreation{
						Description: runtime.OHCDescGTPUUDPIPv4,
						TEID:        p.ULCLTEID,
						IPv4:        net.IP(ulcl4[:]),
					},
				},
			},
		},
		PDNType: &pfcp.PDNType{Value: pfcp.PDNTypeIpv4},
		APNDNN:  &pfcp.APNDNN{Value: p.NetworkInstance},
	}
	raw, err := req.Encode()
	if err != nil {
		return LocalPSAResult{}, fmt.Errorf("n4: encode local psa establishment: %w", err)
	}
	resp, err := c.exchange(ctx, raw, req.SequenceNumber)
	if err != nil {
		return LocalPSAResult{}, err
	}
	er, ok := resp.(*pfcp.SessionEstablishmentResponse)
	if !ok {
		return LocalPSAResult{}, fmt.Errorf("n4: local psa establishment: unexpected response %T", resp)
	}
	if er.Cause.Value != pfcp.CauseRequestAccepted {
		return LocalPSAResult{}, fmt.Errorf("n4: local psa establishment rejected: cause %d", er.Cause.Value)
	}
	out := LocalPSAResult{}
	if er.UPFSEID != nil {
		out.UPSEID = er.UPFSEID.SEID
	}
	for _, cp := range er.CreatedPDR {
		if cp.PDRID.Value == 1 && cp.FTEID != nil {
			out.N9TEID = cp.FTEID.TEID
			if v4 := cp.FTEID.IPv4.To4(); v4 != nil {
				out.N9Addr = netip.AddrFrom4([4]byte(v4))
			}
		}
	}
	if out.N9TEID == 0 && p.N9TEID != 0 {
		out.N9TEID, out.N9Addr = p.N9TEID, p.N9Addr
	}
	if out.N9TEID == 0 {
		return LocalPSAResult{}, fmt.Errorf("n4: local psa establishment: UPF returned no N9 F-TEID in Created PDR")
	}
	return out, nil
}
