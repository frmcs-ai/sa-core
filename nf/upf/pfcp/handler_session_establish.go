// Copyright (c) 2026 MakeMyTechnology. All rights reserved.
//
// handler_session_establish.go — TS 29.244 §7.5.2 Session Establishment.
//
// Holds:
//   - handleSessionEstablishment — top-level §7.5.2 Request handler.
//   - applyCreatePDRToHook  — §7.5.2.2 Create PDR  → ManagerHook.AddPDR + RegisterTEID/UEIP.
//   - applyCreateFARToHook  — §7.5.2.2 Create FAR  → ManagerHook.AddFAR.
//   - applyCreateQERToHook  — §7.5.2.2 Create QER  → ManagerHook.AddQER.
//   - applyCreateURRToHook  — §7.5.2.2 Create URR  → ManagerHook.AddURR.
//
// The Create-* helpers are package-private; they're shared with
// handler_session_modify.go because §7.5.4 Modification may also carry
// Create-* IEs (rules added after Establishment).
package pfcp

import (
	"net"
	"sync/atomic"
	"time"

	genpfcp "github.com/makemytechnology/mmt-studio-core/codecs/gen/pfcp"
	runtime "github.com/makemytechnology/pfcpgen/pkg/runtime"

	"github.com/makemytechnology/mmt-studio-core/nf/upf/internal/logger"
)

// handleSessionEstablishment implements TS 29.244 §7.5.2.
//
// §7.5.2.1 (verbatim): "The PFCP Session Establishment Request
// shall be sent over the Sxa, Sxb, Sxc and N4 interface by the
// CP function to the UP function to establish a new PFCP session."
//
// Decode the full Request via the generated codec. Log IE counts
// so operator tests can confirm wire-level interop. Allocate UP-SEID
// from CP-F-SEID + reply with §7.5.3 Response.
func (h *Handler) handleSessionEstablishment(hdr *runtime.Header, payload []byte, peer *net.UDPAddr) {
	defer h.traceHandler("session_establishment", peer)()

	var req genpfcp.SessionEstablishmentRequest
	if err := req.Decode(payload); err != nil {
		h.log.Warnf("session establish decode from %s: %v",
			peer, err)
		h.sendSessionDecodeReject(peer, genpfcp.MessageTypeSessionEstablishmentResponse,
			req.CPFSEID.SEID, hdr.SequenceNumber, err)
		return
	}

	upSEID := h.nextSEID.Add(1)
	// §7.5.2.1: The Establishment Request header SEID is 0; the
	// CP-allocated SEID is carried in the §8.2.37 CP-F-SEID IE and
	// must be used as the destination SEID in the §7.5.3 Response
	// per §7.2.2.4.2 "…the destination SEID value shall be set to
	// the SEID received in the F-SEID IE of the request".
	cpSEID := req.CPFSEID.SEID
	if !h.hasAssociation(peer) {
		h.sendSessionReject(peer, genpfcp.MessageTypeSessionEstablishmentResponse, cpSEID, hdr.SequenceNumber, CauseNoEstablishedAssociation)
		return
	}
	if err := validateCreatedURRs(req.CreateURR); err != nil {
		h.log.Warnf("PFCP Session Establishment rejected before mutation: %v", err)
		h.sendSessionReject(peer, genpfcp.MessageTypeSessionEstablishmentResponse,
			cpSEID, hdr.SequenceNumber, CauseRequestRejected)
		return
	}

	// §8.2.142 User ID — SUPIF + NAIF decoded to (imsi, pduSessID).
	// Used as the primary key into the UPF C dataplane session
	// table AND as the IMSI prefix on all subsequent log lines for
	// this session.
	imsi, pduSessionID := "", uint8(0)
	if req.UserID != nil {
		// Typed UserID — runtime.UserID has already decoded the
		// §8.2.101 flag-conditional layout. Our SMF puts IMSI in
		// SUPI and pduSessionID in NAI (decimal text); read the
		// typed fields directly.
		imsi = req.UserID.SUPI
		if req.UserID.NAI != "" {
			if n := parseDecUint8(req.UserID.NAI); n != 0 {
				pduSessionID = n
			}
		}
	}

	sess := &HandlerSession{
		UPSEID: upSEID, CPSEID: cpSEID,
		IMSI: imsi, PDUSessionID: pduSessionID,
		Peer: peer, CreatedAt: time.Now(),
		PDRKeys: make(map[uint16]PDRReverseKey),
	}
	// §8.2.61 FQ-CSID — store the raw encodings so §7.4.6 Session Set
	// Deletion can release this session by CSID after a partial CP
	// failure.
	for i := range req.FQCSID {
		sess.CSIDs = append(sess.CSIDs, append([]byte(nil), req.FQCSID[i].Value...))
	}
	h.mu.Lock()
	_, duplicate := h.byIMSI[imsiPduKey{imsi, pduSessionID}]
	h.mu.Unlock()
	if duplicate {
		h.sendSessionReject(peer, genpfcp.MessageTypeSessionEstablishmentResponse, cpSEID, hdr.SequenceNumber, CauseRequestRejected)
		return
	}
	accepted := false
	defer func() {
		if !accepted {
			h.tearDownSession(sess)
		}
	}()
	hook := &checkedManager{ManagerHook: h.mgr}

	// §8.2.144 S-NSSAI (IE type 231) — present when the SMF carried
	// slice identity in §7.5.2. Decoded purely for log visibility +
	// to drive a per-slice CreateSession parameter (sst, sd) below
	// instead of the legacy hard-coded sst=1.
	var sliceSST uint8
	var sliceSD uint32
	if req.SNSSAI != nil && len(req.SNSSAI.Value) >= 4 {
		sliceSST = req.SNSSAI.Value[0]
		sliceSD = uint32(req.SNSSAI.Value[1])<<16 |
			uint32(req.SNSSAI.Value[2])<<8 |
			uint32(req.SNSSAI.Value[3])
	}

	// Wire-level DL bookkeeping for the §7.5.8.2 Downlink Data Report
	// path — DL PDR ID + NOCP arming (runs regardless of ManagerHook).
	h.trackDLStateFromCreate(sess, req.CreatePDR, req.CreateFAR)

	slog := h.log.WithIMSI(imsi)
	slog.Infof("PFCP Session Establishment from %s pduSessID=%d CP-SEID=%#x UP-SEID=%#x SST=%d SD=%#06x createPDR=%d createFAR=%d createURR=%d createQER=%d (TS 29.244 §7.5.2 / §8.2.144)",
		peer, pduSessionID, cpSEID, upSEID, sliceSST, sliceSD,
		len(req.CreatePDR), len(req.CreateFAR),
		len(req.CreateURR), len(req.CreateQER))

	// §8.2.3 F-TEID CH=1 — UP-function F-TEID allocation (advertised
	// via the FTUP feature bit): allocate the N3 tunnel endpoints
	// BEFORE the dataplane walk so the allocated TEIDs are installed
	// as UL demux keys exactly like CP-allocated ones, then returned
	// in §7.5.3 Created PDR.
	chTEIDs, chN3IPv4 := h.allocateChooseTEIDs(req.CreatePDR)

	// Drive the manager hook with the REAL (imsi, pduSessionID)
	// decoded from §8.2.142 UserID — so the UPF C dataplane keys
	// its session table identically to how the SMF Manager called
	// upf.Default.CreateSession/AddPDR/... in cgo mode.
	if h.mgr != nil {
		// Extract spec-typed PDN Type (§8.2.79) and APN-DNN
		// (§8.2.117) when present — both populated by the SMF in
		// the §7.5.2 Establishment IE list.
		var pdnType uint8
		if req.PDNType != nil {
			pdnType = req.PDNType.Value
		}
		dnn := ""
		if req.APNDNN != nil && req.APNDNN.Value != "" {
			dnn = req.APNDNN.Value
		}
		// Absent optional slice identity stays absent (zero), not a
		// fabricated eMBB subscription.
		sst := sliceSST
		if err := hook.CreateSession(imsi, pduSessionID, dnn, sst, sliceSD, 0, pdnType); err != nil {
			slog.Warnf("manager.CreateSession pduSessID=%d UP-SEID=%#x: %v",
				pduSessionID, upSEID, err)
		}
		// Walk Create FAR first so PDRs that reference a FAR-ID
		// find it installed. Likewise Create URR / QER before
		// Create PDR for the same reason. Spec §7.5.2.2 is
		// agnostic on ordering; the C dataplane prefers dep-first.
		for i := range req.CreateFAR {
			applyCreateFARToHook(slog, hook, imsi, pduSessionID, &req.CreateFAR[i])
		}
		for i := range req.CreateURR {
			applyCreateURRToHook(slog, hook, imsi, pduSessionID, &req.CreateURR[i], sess)
		}
		for i := range req.CreateQER {
			applyCreateQERToHook(slog, hook, imsi, pduSessionID, &req.CreateQER[i])
		}
		for i := range req.CreatePDR {
			applyCreatePDRToHook(slog, hook, imsi, pduSessionID, &req.CreatePDR[i], sess, chTEIDs[i], chN3IPv4)
		}

		// Rel-19 Ethernet PDU sessions — §7.5.2.2 PDI Ethernet IEs:
		// Ethernet PDU Session Information (IE 142, ETHI flag = "all
		// DL traffic of the session") and Ethernet Packet Filter
		// (IE 132: MAC / Ethertype / C-TAG / S-TAG match keys). The
		// signalled MACs seed the NW-TT's per-port MAC table (§8.2.98
		// MAC Addresses Detected reporting reads from it).
		for i := range req.CreatePDR {
			pdi := &req.CreatePDR[i].PDI
			if pdi.EthernetPDUSessionInformation != nil &&
				len(pdi.EthernetPDUSessionInformation.Value) >= 1 &&
				pdi.EthernetPDUSessionInformation.Value[0]&0x01 != 0 {
				slog.Infof("PDR %d: Ethernet PDU Session Information ETHI=1 (§8.2.88 — session-level DL match)",
					i+1)
			}
			for j := range pdi.EthernetPacketFilter {
				for _, mac := range pdi.EthernetPacketFilter[j].MACAddress {
					// §8.2.93 MAC address IE: flags octet then the
					// flagged addresses; SOUR(bit1)/DEST(bit2).
					v := mac.Value
					if len(v) >= 7 && v[0]&0x03 != 0 {
						var m [6]byte
						copy(m[:], v[1:7])
						h.nwtt.RegisterDetectedMAC(imsi, pduSessionID, m)
					}
				}
			}
		}

		// Flush only if all rule operations succeeded. §5.2.9 does not
		// allow success after an unapplied rule without negotiated PSUCC.
		if err := hook.CommitSession(imsi, pduSessionID); err != nil {
			slog.Warnf("manager.CommitSession pduSessID=%d UP-SEID=%#x: %v",
				pduSessionID, upSEID, err)
		}
	}

	if hook.err != nil {
		h.log.Warnf("PFCP establishment rejected: %v", hook.err)
		if err := h.tearDownSession(sess); err != nil {
			h.log.Errorf("PFCP failed establishment cleanup requires recovery: %v", err)
		}
		accepted = true // Cleanup attempted before responding; do not repeat it blindly.
		h.sendSessionReject(peer, genpfcp.MessageTypeSessionEstablishmentResponse, cpSEID, hdr.SequenceNumber, CauseRequestRejected)
		return
	}

	// §7.5.3 Created PDR IE — UP-allocated F-TEID. When a Create PDR's
	// PDI F-TEID carries the CHOOSE flag (CH=1, TS 29.244 §8.2.3), the
	// SMF is asking the UP function to allocate the N3 tunnel endpoint;
	// the UPF MUST return the allocated F-TEID per PDR so the CP can
	// wire the N3 downlink. The allocation happened up-front (see
	// allocateChooseTEIDs) so the same TEID is already installed as
	// the dataplane's UL demux key.
	createdPDRs := buildCreatedPDRs(req.CreatePDR, chTEIDs, chN3IPv4)

	resp := &genpfcp.SessionEstablishmentResponse{
		SEID:           cpSEID,
		SequenceNumber: hdr.SequenceNumber,
		NodeID: genpfcp.NodeID{
			Type: 0, // §8.2.38 IPv4
			IPv4: h.nodeIPv4,
		},
		Cause: genpfcp.Cause{Value: 1}, // §8.2.1 "Request accepted (success)"
		UPFSEID: &genpfcp.FSEID{
			SEID: upSEID,
			IPv4: h.nodeIPv4,
		},
		CreatedPDR: createdPDRs,
	}

	// Rel-19 TSC — §7.5.2.1 Create Bridge Info for TSC (IE 194): when
	// the BII flag is set, allocate the DS-TT port for this Ethernet
	// PDU session and answer with §7.5.3.6 Created Bridge Info (IE
	// 195: Port Number + NW-TT Port Number(s) + 5GS User Plane Node
	// ID) — TS 23.502 §4.3.2.2.1 step 10b.
	if req.CreateBridgeInfoForTSC != nil &&
		len(req.CreateBridgeInfoForTSC.Value) >= 1 &&
		req.CreateBridgeInfoForTSC.Value[0]&0x01 != 0 && imsi != "" {
		dstt, nwtts, nodeID := h.nwtt.AllocateDSTTPort(imsi, pduSessionID)
		created := &genpfcp.CreatedBridgeInfoForTSC{
			DSTTPortNumber:      &genpfcp.DSTTPortNumber{Value: encodeCreatedBridgePort(dstt)},
			FiveGSUserPlaneNode: &genpfcp.FiveGSUserPlaneNode{Value: encodeNodeIDValue(nodeID)},
		}
		for _, p := range nwtts {
			created.NWTTPortNumber = append(created.NWTTPortNumber,
				genpfcp.NWTTPortNumber{Value: encodeCreatedBridgePort(p)})
		}
		resp.CreatedBridgeInfoForTSC = created
		slog.Infof("Created Bridge Info for TSC: node=%#x dsttPort=%d nwttPorts=%v (TS 29.244 §7.5.3.6)",
			nodeID, dstt, nwtts)
	}
	out, err := stripHeader(resp)
	if err != nil {
		h.log.Warnf("session establish response encode: %v", err)
		return
	}
	h.mu.Lock()
	rememberCreatedRules(sess, req.CreatePDR, req.CreateQER, req.CreateURR, chTEIDs, chN3IPv4)
	h.sessions[upSEID] = sess
	if imsi != "" {
		h.byIMSI[imsiPduKey{imsi, pduSessionID}] = sess
	}
	h.mu.Unlock()
	accepted = true
	_ = h.t.SendResponse(peer, genpfcp.MessageTypeSessionEstablishmentResponse,
		cpSEID, hdr.SequenceNumber, out)
}

// applyCreatePDRToHook decodes a §7.5.2.2 Create PDR grouped IE and
// invokes hook.AddPDR. Mirrors the inverse of upfclient's buildCreatePDR;
// both sides share the opaque SDF Filter payload shape (§8.2.5 FD bit).
//
// Per TS 29.244 v19.5.0 §7.5.2.2 the PDI also conveys fast-path match
// keys that the UP function needs to populate its forwarding tables:
//
//   - §8.2.62 UE IP Address IE — when the PDI's Source Interface
//     identifies the core side (downlink), this is the UE's IPv4 the
//     UPF matches against the IP destination of N6-side packets.
//     Octet 5 V4=1 + S/D=1 (PDI use) → octets 6..9 carry the IPv4.
//
//   - §8.2.3 F-TEID IE — when the PDI's Source Interface identifies
//     the access side (uplink), this is the GTP-U TEID + UPF N3
//     IPv4 the UPF uses as ingress demux for incoming N3 GTP-U.
//     Octet 5 CH=0 + V4=1 → octets 6..9 carry the TEID, octets
//     10..13 carry the IPv4.
//
// After AddPDR succeeds we feed both keys to RegisterUEIP /
// RegisterTEID so the dataplane fast-path hash tables are
// populated. Without these calls the C dataplane's ueip_hash and
// teid_hash stay empty and every UE packet is dropped.
//
// Known §7.5.2.2 establishment gaps (single-element parsing today):
//
//   - Multi-QER per PDR — §7.5.2.2 PDR Table line for QER ID:
//     "Several IEs within the same IE type may be present to provide
//     multiple QER IDs in a single PDR." We read pdr.QERID[0] only
//     (the C upf_pdr_t holds a single qer_id). The SMF chains exactly
//     ONE QER into each PDR: the session-level Session-AMBR QER
//     (§7.5.2.5) on the default PDRs, the per-flow QER on dedicated
//     QoS-flow PDRs. Session-AMBR still covers the dedicated non-GBR
//     flows because installing/updating the session-level QER also
//     programs the C dataplane's per-session AMBR meter (see
//     applyCreateQERToHook) — the classifier applies it to every
//     non-GBR PDR regardless of which QER the PDR references
//     (TS 23.501 §5.7.3: GBR flows are exempt).
//
//   - Multi-URR per PDR — §7.5.2.2 PDR Table line for URR ID: same
//     "several IEs ... may be present" wording. We read pdr.URRID[0]
//     only. Each PDR thus measures exactly one URR; multi-URR
//     accounting (e.g., separate online/offline charging anchors)
//     would need n>1 support both in the C upf_pdr_t (currently a
//     single uint32 urr_id) and here.
//
//   - Multi UE-IP per PDR — pdr.PDI.UEIPAddress is iterated only
//     for the first IPv4 entry (intentional for v4-only deployment).
//     Dual-stack v4+v6 PDRs aren't supported until upf_pdr_t.ue_addr6
//     is wired through and the classifier learns the v6 path.
//
//   - §7.5.2.2 Outer Header Removal IE — the C side strips GTP-U
//     unconditionally on UL ingress; we don't honour an explicit
//     OHR IE in the PDR. Functionally correct for N3 GTP-U/IPv4
//     traffic, but a Type=2 (UDP/IPv4) or Type=3 (IPv6) etc. PDI
//     would not get the right strip behaviour without OHR-driven
//     dispatch in upf_pkt_io.c.
//
// chTEID / chN3IPv4 carry the UP-allocated F-TEID for a PDI with
// CH=1 (§8.2.3 CHOOSE — allocated by allocateChooseTEIDs before the
// walk, returned to the CP in §7.5.3 Created PDR); both are zero for
// CP-allocated (CH=0) PDRs.
func applyCreatePDRToHook(log *logger.Logger, hook ManagerHook,
	imsi string, pduSessionID uint8, pdr *genpfcp.CreatePDR,
	sess *HandlerSession, chTEID, chN3IPv4 uint32) {
	var farID, qerID, urrID uint32
	if pdr.FARID != nil {
		farID = pdr.FARID.Value
	}
	if len(pdr.QERID) > 0 {
		qerID = pdr.QERID[0].Value
	}
	if len(pdr.URRID) > 0 {
		urrID = pdr.URRID[0].Value
	}
	var qfi uint8
	if len(pdr.PDI.QFI) > 0 {
		qfi = pdr.PDI.QFI[0].Value
	}
	// §7.5.2.2 PDI: "several IEs with the same IE type may be present
	// to represent multiple SDF filters" — forward EVERY §8.2.5 Flow
	// Description, newline-joined; upf_dp_add_pdr parses one filter
	// per line into upf_pdr_t.sdf[UPF_MAX_SDF_FILTERS] (OR match).
	sdf := joinSDFDescriptions(pdr.PDI.SDFFilter)

	// Extract §8.2.62 UE IP Address (DL match) — first entry's V4
	// only; PDI may carry multiple but our forwarding model uses
	// the destination IPv4 entry. runtime.UEIPAddress decodes the
	// flag-conditional layout; we just read the IPv4 field.
	var ueIPv4 uint32
	for _, ue := range pdr.PDI.UEIPAddress {
		if v4 := ue.IPv4.To4(); v4 != nil {
			ueIPv4 = uint32(v4[0])<<24 | uint32(v4[1])<<16 | uint32(v4[2])<<8 | uint32(v4[3])
			break
		}
	}
	// Extract §8.2.3 F-TEID (UL match). CH=1 uses the UP-allocated
	// TEID handed in by the caller; CH=0 uses the CP-allocated one
	// from the PDI.
	var teid, n3IPv4 uint32
	if pdr.PDI.FTEID != nil {
		if pdr.PDI.FTEID.CH {
			teid, n3IPv4 = chTEID, chN3IPv4
		} else {
			teid = pdr.PDI.FTEID.TEID
			if v4 := pdr.PDI.FTEID.IPv4; v4 != nil {
				if v4 := v4.To4(); v4 != nil {
					n3IPv4 = uint32(v4[0])<<24 | uint32(v4[1])<<16 | uint32(v4[2])<<8 | uint32(v4[3])
				}
			}
		}
	}

	if err := hook.AddPDR(imsi, pduSessionID, pdr.PDRID.Value, pdr.Precedence.Value,
		pdr.PDI.SourceInterface.Value, qfi, farID, qerID, urrID, sdf,
		ueIPv4, teid, n3IPv4); err != nil {
		log.Warnf("hook.AddPDR pdrID=%d: %v", pdr.PDRID.Value, err)
		return
	}
	log.Infof("  UPF installed PDR-%d pduSessID=%d prec=%d QFI=%d src=%d → FAR-%d QER-%d URR-%d SDF=%q",
		pdr.PDRID.Value, pduSessionID, pdr.Precedence.Value, qfi,
		pdr.PDI.SourceInterface.Value, farID, qerID, urrID, sdf)

	// Populate fast-path indices on the C dataplane. Source Interface
	// values per §8.2.10: 0=Access (UL), 1=Core (DL), 2=SGi-LAN/N6-LAN,
	// 3=CP function. Use the carried key — if both happen to be set
	// (unusual but spec-legal), register both.
	// Track per-PDR (TEID, UE-IP) so §7.5.4.6 Remove PDR releases
	// exactly the keys this rule installed, and §7.5.6 deletion
	// sweeps every key the session still owns. Entry exists for
	// the PDR even if both keys are zero — that anchors the slot
	// so a later Remove PDR doesn't have to special-case "I never
	// recorded this PDR".
	var key PDRReverseKey
	if ueIPv4 != 0 {
		if err := hook.RegisterUEIP(ueIPv4, imsi, pduSessionID); err != nil {
			log.Warnf("hook.RegisterUEIP ueIPv4=0x%08X pdrID=%d: %v",
				ueIPv4, pdr.PDRID.Value, err)
		} else {
			key.UEIP = ueIPv4
			log.Infof("  UPF dataplane registered UE IPv4=%d.%d.%d.%d for pduSessID=%d (TS 29.244 §8.2.62)",
				byte(ueIPv4>>24), byte(ueIPv4>>16), byte(ueIPv4>>8), byte(ueIPv4),
				pduSessionID)
		}
	}
	if teid != 0 {
		// Direction for GTP-U ingress demux follows the PDI Source
		// Interface (§8.2.10): CORE (1) marks an N9 tunnel from a
		// downstream PSA — the ULCL return leg of §5.17.2 — whose
		// inner packets are DL for this UE. Everything else (ACCESS,
		// SGi-LAN, CP) classifies UL.
		dir := teidDirection(pdr.PDI.SourceInterface.Value)
		if err := hook.RegisterTEID(teid, imsi, pduSessionID, dir); err != nil {
			log.Warnf("hook.RegisterTEID teid=0x%08X pdrID=%d: %v",
				teid, pdr.PDRID.Value, err)
		} else {
			key.TEID = teid
			log.Infof("  UPF dataplane registered %s TEID=0x%08X (N3 IPv4=%d.%d.%d.%d) for pduSessID=%d (TS 29.244 §8.2.3)",
				map[uint8]string{0: "UL", 1: "DL(N9)"}[dir], teid,
				byte(n3IPv4>>24), byte(n3IPv4>>16), byte(n3IPv4>>8), byte(n3IPv4),
				pduSessionID)
		}
	}
	if sess != nil {
		sess.PDRKeys[pdr.PDRID.Value] = key
	}
}

// applyCreateFARToHook decodes §7.5.2.2 Create FAR. Apply Action bits
// map back to Manager's scalar action code (1=FORW, 2=BUFF, 3=DROP).
func applyCreateFARToHook(log *logger.Logger, hook ManagerHook,
	imsi string, pduSessionID uint8, far *genpfcp.CreateFAR) {
	var action uint8
	switch {
	case far.ApplyAction.FORW == 1:
		action = 1
	case far.ApplyAction.BUFF == 1:
		action = 2
	case far.ApplyAction.DROP == 1:
		action = 3
	default:
		action = 1
	}
	var dstIface uint8
	var teid, peerAddr uint32
	var peerPort uint16
	var ohcType uint8
	if fp := far.ForwardingParameters; fp != nil {
		dstIface = fp.DestinationInterface.Value
		if fp.OuterHeaderCreation != nil {
			teid, peerAddr = readOHCGTPUv4(fp.OuterHeaderCreation)
			if teid != 0 || peerAddr != 0 {
				ohcType = 1 // GTP-U/UDP/IPv4
				peerPort = 2152
			}
		}
	}
	if err := hook.AddFAR(imsi, pduSessionID, far.FARID.Value, action, dstIface,
		teid, peerAddr, peerPort, ohcType); err != nil {
		log.Warnf("hook.AddFAR farID=%d: %v", far.FARID.Value, err)
		return
	}
	log.Infof("  UPF installed FAR-%d pduSessID=%d action=%d dstIface=%d teid=%#x peer=%#x",
		far.FARID.Value, pduSessionID, action, dstIface, teid, peerAddr)
}

// teidDirection maps a PDI Source Interface (TS 29.244 §8.2.10:
// 0=Access, 1=Core, 2=SGi-LAN/N6-LAN, 3=CP-function) to the GTP-U
// ingress classify direction for the PDR's F-TEID demux key: CORE
// means the tunnel carries traffic ARRIVING from the core side — an
// N9 leg from a downstream PSA (the ULCL return leg, §5.17.2) — so
// its inner packets are DL for the UE; every other source classifies
// UL, preserving the pre-ULCL behaviour.
func teidDirection(sourceInterface uint8) uint8 {
	if sourceInterface == 1 {
		return 1
	}
	return 0
}

// joinSDFDescriptions renders the newline-joined §8.2.5 Flow
// Description list the C dataplane's SDF parser consumes (one
// IPFilterRule per line).
func joinSDFDescriptions(filters []genpfcp.SDFFilter) string {
	var b []byte
	for i := range filters {
		if fd := filters[i].FlowDescription; fd != "" {
			if len(b) > 0 {
				b = append(b, '\n')
			}
			b = append(b, fd...)
		}
	}
	return string(b)
}

// sessionQERID is the well-known ID of the session-level Session-AMBR
// QER this repo's SMF installs (nf/smf/internal/n4 SessionQERID): the
// QER referenced by all default-flow PDRs, carrying the Session-AMBR
// as MBR (TS 29.244 §7.5.2.5, Table 7.5.2.5-1) and no QFI.
const sessionQERID = 1

// applySessionAMBRFromQER programs the C dataplane's per-session AMBR
// meter (TS 23.501 §5.7.1.6) whenever the session-level QER is
// installed or updated. Without this, dedicated QoS-flow PDRs — which
// reference their per-flow QER instead (the C PDR holds one QER ID) —
// would escape Session-AMBR policing; the session meter covers every
// non-GBR PDR of the session (§5.7.3 exempts GBR flows).
func applySessionAMBRFromQER(log *logger.Logger, hook ManagerHook,
	imsi string, pduSessionID uint8, qerID uint32, qfi uint8, mbrUL, mbrDL uint64) {
	if qerID != sessionQERID || qfi != 0 || (mbrUL == 0 && mbrDL == 0) {
		return
	}
	if err := hook.SetSessionAMBR(imsi, pduSessionID, mbrUL, mbrDL); err != nil {
		log.Warnf("hook.SetSessionAMBR pduSessID=%d: %v", pduSessionID, err)
		return
	}
	log.Infof("  UPF session-AMBR meter set from QER-%d pduSessID=%d UL=%d DL=%d kbps (TS 23.501 §5.7.1.6)",
		qerID, pduSessionID, mbrUL, mbrDL)
}

// applyCreateQERToHook decodes §7.5.2.2 Create QER.
func applyCreateQERToHook(log *logger.Logger, hook ManagerHook,
	imsi string, pduSessionID uint8, qer *genpfcp.CreateQER) {
	var qfi uint8
	if qer.QFI != nil {
		qfi = qer.QFI.Value
	}
	var mbrUL, mbrDL, gbrUL, gbrDL uint64
	if qer.MBR != nil {
		mbrUL, mbrDL = qer.MBR.UL, qer.MBR.DL
	}
	if qer.GBR != nil {
		gbrUL, gbrDL = qer.GBR.UL, qer.GBR.DL
	}
	if err := hook.AddQER(imsi, pduSessionID, qer.QERID.Value, qfi,
		qer.GateStatus.ULGate, qer.GateStatus.DLGate,
		mbrUL, mbrDL, gbrUL, gbrDL); err != nil {
		log.Warnf("hook.AddQER qerID=%d: %v", qer.QERID.Value, err)
		return
	}
	applySessionAMBRFromQER(log, hook, imsi, pduSessionID, qer.QERID.Value, qfi, mbrUL, mbrDL)
	// MBR/GBR IE values are kilobits-per-second per TS 29.244 v19.5.0
	// §8.2.8 / §8.2.9: "The UL/DL MBR fields shall be encoded as
	// kilobits per second (1 kbps = 1000 bps) in binary value." The
	// upf.context summary downstream prints the same numbers as kbps;
	// keeping the unit label consistent here.
	log.Infof("  UPF installed QER-%d pduSessID=%d QFI=%d gateUL=%d gateDL=%d MBR=%d/%d GBR=%d/%d (kbps)",
		qer.QERID.Value, pduSessionID, qfi,
		qer.GateStatus.ULGate, qer.GateStatus.DLGate,
		mbrUL, mbrDL, gbrUL, gbrDL)
}

// applyCreateURRToHook decodes §7.5.2.2 Create URR.
func applyCreateURRToHook(log *logger.Logger, hook ManagerHook,
	imsi string, pduSessionID uint8, urr *genpfcp.CreateURR,
	sess *HandlerSession) {
	// MeasurementMethod bit layout: EVENT=bit2, VOLUM=bit1, DURAT=bit0.
	measMethod := (urr.MeasurementMethod.EVENT&1)<<2 |
		(urr.MeasurementMethod.VOLUM&1)<<1 |
		(urr.MeasurementMethod.DURAT & 1)
	// TS 29.244 v19.5.0 §8.2.19 has three trigger octets. Preserve
	// all 24 bits so Rel-19 triggers cannot be silently truncated.
	reportTrigger := urr.ReportingTriggers.Flags
	var volUL, volDL uint64
	var measurementPeriod, timeSec uint32
	if urr.MeasurementPeriod != nil {
		measurementPeriod = urr.MeasurementPeriod.Value
	}
	if urr.VolumeThreshold != nil {
		// Typed §8.2.13 — generator decoded the flag-conditional
		// volume fields. Read UL/DL directly; ignore TotalVolume
		// for now (not used by the dataplane today).
		if urr.VolumeThreshold.UplinkVolume != nil {
			volUL = *urr.VolumeThreshold.UplinkVolume
		}
		if urr.VolumeThreshold.DownlinkVolume != nil {
			volDL = *urr.VolumeThreshold.DownlinkVolume
		}
	}
	if urr.TimeThreshold != nil {
		timeSec = urr.TimeThreshold.Seconds
	}
	if err := hook.AddURR(imsi, pduSessionID, urr.URRID.Value,
		measMethod, reportTrigger, measurementPeriod, volUL, volDL, timeSec); err != nil {
		log.Warnf("hook.AddURR urrID=%d: %v", urr.URRID.Value, err)
		return
	}
	// Track on the session so handleSessionDeletion can fetch and
	// log final per-URR vol/pkt counters via hook.URRStats.
	if sess != nil {
		sess.URRIDs = append(sess.URRIDs, urr.URRID.Value)
	}
	log.Infof("  UPF installed URR-%d pduSessID=%d measMethod=%#x trigger=%#06x measurementPeriod=%ds volThresh=%d/%d timeThresh=%ds",
		urr.URRID.Value, pduSessionID, measMethod, reportTrigger,
		measurementPeriod, volUL, volDL, timeSec)
}

// n3TEIDCounter backs UP-allocated N3 F-TEIDs (TS 29.244 §5.8.2 —
// F-TEID allocation in the UP function). A process-wide monotonic
// counter is sufficient: TEIDs must be unique per UP N3 endpoint,
// and the dataplane keys uplink lookups by TEID.
var n3TEIDCounter atomic.Uint32

func allocN3TEID() uint32 {
	for {
		if v := n3TEIDCounter.Add(1); v != 0 {
			return v
		}
	}
}

// allocateChooseTEIDs walks the Create PDR list and allocates one N3
// TEID per PDI carrying the §8.2.3 CHOOSE flag (CH=1). Returns the
// per-index allocation plus the UPF's N3 IPv4 (UPF_N3_IP, default
// loopback) in host order — handed both to the dataplane install walk
// and to the §7.5.3 Created PDR builder so wire and dataplane agree.
func (h *Handler) allocateChooseTEIDs(pdrs []genpfcp.CreatePDR) (map[int]uint32, uint32) {
	var chTEIDs map[int]uint32
	for i := range pdrs {
		if pdrs[i].PDI.FTEID != nil && pdrs[i].PDI.FTEID.CH {
			if chTEIDs == nil {
				chTEIDs = make(map[int]uint32)
			}
			chTEIDs[i] = allocN3TEID()
		}
	}
	if chTEIDs == nil {
		return nil, 0
	}
	// TS 38.413 §9.3.1.6 GTPTunnel: the gNB receives this advertised
	// address. It is pinned at construction, never inferred or substituted.
	var n3IPv4 uint32
	if v4 := h.n3IPv4; v4 != nil {
		n3IPv4 = uint32(v4[0])<<24 | uint32(v4[1])<<16 | uint32(v4[2])<<8 | uint32(v4[3])
	}
	return chTEIDs, n3IPv4
}

// buildCreatedPDRs renders the §7.5.3 Created PDR IEs for every CH=1
// PDR from the allocation map produced by allocateChooseTEIDs.
func buildCreatedPDRs(pdrs []genpfcp.CreatePDR, chTEIDs map[int]uint32, n3IPv4 uint32) []genpfcp.CreatedPDR {
	if len(chTEIDs) == 0 {
		return nil
	}
	ip := net.IPv4(byte(n3IPv4>>24), byte(n3IPv4>>16), byte(n3IPv4>>8), byte(n3IPv4)).To4()
	out := make([]genpfcp.CreatedPDR, 0, len(chTEIDs))
	for i := range pdrs {
		teid, ok := chTEIDs[i]
		if !ok {
			continue
		}
		out = append(out, genpfcp.CreatedPDR{
			PDRID: pdrs[i].PDRID,
			FTEID: &runtime.FTEID{TEID: teid, IPv4: ip},
		})
	}
	return out
}
