// Copyright (c) 2026 MakeMyTechnology. All rights reserved.

package ngap

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"time"

	asnruntime "github.com/makemytechnology/asn1go/pkg/runtime"
	genngap "github.com/makemytechnology/mmt-studio-core/codecs/gen/ngap"
	"github.com/makemytechnology/mmt-studio-core/nf/amf/ngap/wire"
)

// procCodeNGSetup is the NG Setup elementary procedure identifier
// (TS 38.413 §9.4 Table 9.4-1) — id-NGSetup = 21.
const procCodeNGSetup = 21

// handleNGSetup processes one NG Setup Request and emits either an
// NG Setup Response or an NG Setup Failure. Procedure: TS 38.413
// §8.7.1 (happy path) / §8.7.1.3 (failure) / §8.7.1.4 (abnormal).
//
// onSuccess (may be nil) is invoked after a successful NG Setup with
// the gNB's GlobalGnbIDHex — used by the Server to remember the
// peer→gNB mapping for InitialUEMessage handlers.
//
// ownerAddr (may be "") is this pod's cross-pod-forwarding address
// (AMF_POD_ADDR); when set, the persisted gnb-ctx record advertises
// this pod as the association's owner (implementation architecture —
// see forward.go; not a 3GPP IE). Empty ownerAddr clears any prior
// ownership advertisement: an unconfigured pod cannot serve forwards.
func handleNGSetup(
	ctx context.Context,
	store *GnbStore,
	identity AMFIdentity,
	ownerAddr string,
	conn IncomingConn,
	env *wire.Envelope,
	stream int,
	log *slog.Logger,
	onSuccess func(globalGnbIDHex string, g *GnbContext),
) {
	if env.Type != wire.InitiatingMessage {
		log.Warn("ngap: NG Setup not an initiating message",
			"peer", conn.RemoteAddr(), "type", env.Type.String())
		return
	}

	var req genngap.NGSetupRequest
	if err := req.UnmarshalAPER(env.Value); err != nil {
		log.Error("ngap: NG Setup decode failed",
			"peer", conn.RemoteAddr(), "err", err)
		sendNGSetupFailure(conn, stream, causeProtocol(genngap.CauseProtocolTransferSyntaxError), log)
		return
	}

	parsed, perr := parseNGSetupRequest(&req)
	if perr != nil {
		log.Warn("ngap: NG Setup parse failed",
			"peer", conn.RemoteAddr(), "err", perr)
		sendNGSetupFailure(conn, stream, causeProtocol(genngap.CauseProtocolSemanticError), log)
		return
	}

	// TS 38.413 §8.7.1.4 — empty SupportedTAList = unrecognised gNB.
	if len(parsed.SupportedTAs) == 0 {
		log.Warn("ngap: NG Setup with empty SupportedTAList",
			"peer", conn.RemoteAddr(), "gnb", parsed.GlobalGnbIDHex)
		sendNGSetupFailure(conn, stream, causeMisc(genngap.CauseMiscUnknownPLMNOrSNPN), log)
		return
	}

	// TS 38.413 §8.7.1.4 — reject if AMF and gNB share no PLMN.
	if !plmnIntersects(parsed.SupportedTAs, identity.PLMNSupportList) {
		log.Warn("ngap: NG Setup rejected: no shared PLMN",
			"peer", conn.RemoteAddr(),
			"gnb", parsed.GlobalGnbIDHex)
		sendNGSetupFailure(conn, stream, causeMisc(genngap.CauseMiscUnknownPLMNOrSNPN), log)
		return
	}

	// Idempotent UDSF write: NG re-setup just overwrites (TS 38.413
	// §8.7.1.2 — re-setup is allowed any time). Preserve RegisteredAt
	// from a prior record if present.
	now := time.Now().UTC()
	registeredAt := now
	if existing, err := store.Get(ctx, parsed.GlobalGnbIDHex); err == nil && existing != nil {
		registeredAt = existing.RegisteredAt
	}
	parsed.RegisteredAt = registeredAt
	parsed.LastSetupAt = now
	if ownerAddr != "" {
		// Ownership registry stamp for cross-pod N2 forwarding
		// (forward.go — implementation architecture, not a 3GPP IE):
		// this pod now terminates the gNB's association; the periodic
		// refresher keeps the liveness bound current after this.
		parsed.OwnerAddr = ownerAddr
		parsed.OwnerRefreshedAt = now
	}
	if err := store.Put(ctx, parsed); err != nil {
		log.Error("ngap: persist gNB context to UDSF failed",
			"peer", conn.RemoteAddr(), "gnb", parsed.GlobalGnbIDHex, "err", err)
		// TS 38.413 §9.3.1.2 Cause.misc:overload — a genuine UDSF
		// outage is operationally close enough; we cannot commit the
		// gNB-context durably so we must not respond OK.
		sendNGSetupFailure(conn, stream, causeMisc(genngap.CauseMiscControlProcessingOverload), log)
		return
	}

	resp, err := buildNGSetupResponse(identity)
	if err != nil {
		log.Error("ngap: build NG Setup Response failed", "err", err)
		sendNGSetupFailure(conn, stream, causeProtocol(genngap.CauseProtocolUnspecified), log)
		return
	}
	inner, err := resp.MarshalAPER()
	if err != nil {
		log.Error("ngap: encode NG Setup Response failed", "err", err)
		sendNGSetupFailure(conn, stream, causeProtocol(genngap.CauseProtocolUnspecified), log)
		return
	}
	pdu, err := wire.Encode(&wire.Envelope{
		Type:          wire.SuccessfulOutcome,
		ProcedureCode: procCodeNGSetup,
		Criticality:   wire.CriticalityReject,
		Value:         inner,
	})
	if err != nil {
		log.Error("ngap: envelope NG Setup Response failed", "err", err)
		return
	}
	if err := conn.Send(pdu, stream); err != nil {
		log.Error("ngap: send NG Setup Response failed", "err", err)
		return
	}
	if onSuccess != nil {
		onSuccess(parsed.GlobalGnbIDHex, parsed)
	}
	log.Info("ngap: NG Setup accepted",
		"peer", conn.RemoteAddr(),
		"gnb", parsed.GlobalGnbIDHex,
		"name", parsed.RanNodeName,
		"TAs", len(parsed.SupportedTAs))
}

// parseNGSetupRequest extracts the IEs the AMF cares about from the
// decoded request. Returns an error only on structurally impossible
// inputs (e.g. missing GlobalRANNodeID — a hard requirement per
// TS 38.413 §9.2.6.1).
func parseNGSetupRequest(req *genngap.NGSetupRequest) (*GnbContext, error) {
	g := &GnbContext{}
	var sawGlobalID bool

	for i := range req.ProtocolIEs {
		ie := &req.ProtocolIEs[i]
		switch int64(ie.Id) {
		case int64(genngap.IdGlobalRANNodeID):
			ranID := ie.Value.GlobalRANNodeID
			if ranID == nil {
				continue
			}
			switch {
			case ranID.GlobalGNBID != nil:
				gnb := ranID.GlobalGNBID
				g.PLMN = append([]byte(nil), gnb.PLMNIdentity...)
				if gnb.GNBID.GNBID != nil {
					g.GlobalGnbIDHex = FormatGlobalGnbIDHex(gnb.GNBID.GNBID.Bytes)
				}
				sawGlobalID = true
			case ranID.GlobalN3IWFID != nil:
				// GlobalRANNodeID choice global-N3IWF-ID (TS 38.413
				// §9.3.1.5): the peer is a non-3GPP interworking node.
				// The 16-bit N3IWF ID (§9.3.1.57) hex-renders as the
				// record key; NonThreeGPP marks the access type for the
				// CM-IDLE downlink decision (NOTIFICATION, not paging).
				n3 := ranID.GlobalN3IWFID
				g.PLMN = append([]byte(nil), n3.PLMNIdentity...)
				if n3.N3IWFID.N3IWFID != nil {
					g.GlobalGnbIDHex = FormatGlobalGnbIDHex(n3.N3IWFID.N3IWFID.Bytes)
				}
				g.NonThreeGPP = true
				sawGlobalID = true
			}
		case int64(genngap.IdRANNodeName):
			if ie.Value.RANNodeName != nil {
				g.RanNodeName = string(*ie.Value.RANNodeName)
			}
		case int64(genngap.IdSupportedTAList):
			g.SupportedTAs = flattenSupportedTAList(ie.Value.SupportedTAList)
		case int64(genngap.IdDefaultPagingDRX):
			if ie.Value.PagingDRX != nil {
				g.DefaultPagingDRX = ie.Value.PagingDRX.String()
			}
		}
	}
	if !sawGlobalID {
		return nil, errors.New("ngap: missing mandatory GlobalRANNodeID")
	}
	if g.GlobalGnbIDHex == "" {
		return nil, errors.New("ngap: empty GlobalGNBID.GNBID bit string")
	}
	return g, nil
}

func flattenSupportedTAList(sta *genngap.SupportedTAList) []SupportedTAItem {
	if sta == nil {
		return nil
	}
	out := make([]SupportedTAItem, 0, len(*sta))
	for _, it := range *sta {
		item := SupportedTAItem{
			TAC: append([]byte(nil), it.TAC...),
		}
		for _, bp := range it.BroadcastPLMNList {
			item.BroadcastPLMNs = append(item.BroadcastPLMNs,
				append([]byte(nil), bp.PLMNIdentity...))
		}
		out = append(out, item)
	}
	return out
}

// plmnIntersects implements the TS 38.413 §8.7.1.4 PLMN-match check
// (reject if no PLMN broadcast by the gNB is in the AMF's served set).
func plmnIntersects(tas []SupportedTAItem, served []PLMNSupport) bool {
	if len(served) == 0 {
		// No served-PLMN list configured → accept all (test mode).
		return true
	}
	servedSet := make(map[string]struct{}, len(served))
	for _, p := range served {
		servedSet[string(p.PLMN)] = struct{}{}
	}
	for _, ta := range tas {
		for _, bp := range ta.BroadcastPLMNs {
			if _, ok := servedSet[string(bp)]; ok {
				return true
			}
		}
	}
	return false
}

// buildNGSetupResponse assembles the NGSetupResponse IEs from AMF
// configuration. Mandatory IEs (TS 38.413 §9.2.6.2 Table 9.2.6.2-1):
// AMFName, ServedGUAMIList, RelativeAMFCapacity, PLMNSupportList.
func buildNGSetupResponse(id AMFIdentity) (*genngap.NGSetupResponse, error) {
	if id.AMFName == "" {
		return nil, errors.New("ngap: identity AMFName is empty")
	}
	if len(id.ServedGUAMIs) == 0 {
		return nil, errors.New("ngap: identity ServedGUAMIs is empty")
	}
	if len(id.PLMNSupportList) == 0 {
		return nil, errors.New("ngap: identity PLMNSupportList is empty")
	}

	amfName := genngap.AMFName(id.AMFName)

	served := make(genngap.ServedGUAMIList, 0, len(id.ServedGUAMIs))
	for _, g := range id.ServedGUAMIs {
		if len(g.PLMN) != 3 {
			return nil, fmt.Errorf("ngap: served GUAMI PLMN must be 3 octets, got %d", len(g.PLMN))
		}
		region := asnruntime.BitString{Bytes: []byte{g.AMFRegionID}, BitLength: 8}
		setBytes := []byte{byte(g.AMFSetID >> 2), byte((g.AMFSetID & 0x3) << 6)}
		setID := asnruntime.BitString{Bytes: setBytes, BitLength: 10}
		pointer := asnruntime.BitString{Bytes: []byte{g.AMFPointer << 2}, BitLength: 6}
		served = append(served, genngap.ServedGUAMIItem{
			GUAMI: genngap.GUAMI{
				PLMNIdentity: genngap.PLMNIdentity(append([]byte(nil), g.PLMN...)),
				AMFRegionID:  genngap.AMFRegionID(region),
				AMFSetID:     genngap.AMFSetID(setID),
				AMFPointer:   genngap.AMFPointer(pointer),
			},
		})
	}

	plmnSupport := make(genngap.PLMNSupportList, 0, len(id.PLMNSupportList))
	for _, p := range id.PLMNSupportList {
		if len(p.PLMN) != 3 {
			return nil, fmt.Errorf("ngap: support PLMN must be 3 octets, got %d", len(p.PLMN))
		}
		if len(p.SNSSAIs) == 0 {
			return nil, errors.New("ngap: support PLMN has no configured S-NSSAI")
		}
		slices := make(genngap.SliceSupportList, 0, len(p.SNSSAIs))
		for _, ns := range p.SNSSAIs {
			snssai := genngap.SNSSAI{SST: genngap.SST([]byte{ns.SST})}
			if len(ns.SD) > 0 {
				sd := genngap.SD(append([]byte(nil), ns.SD...))
				snssai.SD = &sd
			}
			slices = append(slices, genngap.SliceSupportItem{SNSSAI: snssai})
		}
		plmnSupport = append(plmnSupport, genngap.PLMNSupportItem{
			PLMNIdentity:     genngap.PLMNIdentity(append([]byte(nil), p.PLMN...)),
			SliceSupportList: slices,
		})
	}

	capacity := genngap.RelativeAMFCapacity(id.RelativeAMFCapacity)

	resp := &genngap.NGSetupResponse{
		ProtocolIEs: []genngap.NGSetupResponseIEsEntry{
			{
				Id:          genngap.ProtocolIEID(genngap.IdAMFName),
				Criticality: genngap.CriticalityReject,
				Value: genngap.NGSetupResponseIEsValue{
					Present: genngap.NGSetupResponseIEsValuePresentAMFName,
					AMFName: &amfName,
				},
			},
			{
				Id:          genngap.ProtocolIEID(genngap.IdServedGUAMIList),
				Criticality: genngap.CriticalityReject,
				Value: genngap.NGSetupResponseIEsValue{
					Present:         genngap.NGSetupResponseIEsValuePresentServedGUAMIList,
					ServedGUAMIList: &served,
				},
			},
			{
				Id:          genngap.ProtocolIEID(genngap.IdRelativeAMFCapacity),
				Criticality: genngap.CriticalityIgnore,
				Value: genngap.NGSetupResponseIEsValue{
					Present:             genngap.NGSetupResponseIEsValuePresentRelativeAMFCapacity,
					RelativeAMFCapacity: &capacity,
				},
			},
			{
				Id:          genngap.ProtocolIEID(genngap.IdPLMNSupportList),
				Criticality: genngap.CriticalityReject,
				Value: genngap.NGSetupResponseIEsValue{
					Present:         genngap.NGSetupResponseIEsValuePresentPLMNSupportList,
					PLMNSupportList: &plmnSupport,
				},
			},
		},
	}
	return resp, nil
}

// --- failure helpers ---

func causeProtocol(p genngap.CauseProtocol) *genngap.Cause {
	pv := p
	return &genngap.Cause{
		Present:  genngap.CausePresentProtocol,
		Protocol: &pv,
	}
}

func causeMisc(m genngap.CauseMisc) *genngap.Cause {
	mv := m
	return &genngap.Cause{
		Present: genngap.CausePresentMisc,
		Misc:    &mv,
	}
}

func sendNGSetupFailure(conn IncomingConn, stream int, cause *genngap.Cause, log *slog.Logger) {
	fail := &genngap.NGSetupFailure{
		ProtocolIEs: []genngap.NGSetupFailureIEsEntry{
			{
				Id:          genngap.ProtocolIEID(genngap.IdCause),
				Criticality: genngap.CriticalityIgnore,
				Value: genngap.NGSetupFailureIEsValue{
					Present: genngap.NGSetupFailureIEsValuePresentCause,
					Cause:   cause,
				},
			},
		},
	}
	inner, err := fail.MarshalAPER()
	if err != nil {
		log.Error("ngap: encode NG Setup Failure failed", "err", err)
		return
	}
	pdu, err := wire.Encode(&wire.Envelope{
		Type:          wire.UnsuccessfulOutcome,
		ProcedureCode: procCodeNGSetup,
		Criticality:   wire.CriticalityReject,
		Value:         inner,
	})
	if err != nil {
		log.Error("ngap: envelope NG Setup Failure failed", "err", err)
		return
	}
	if err := conn.Send(pdu, stream); err != nil {
		log.Error("ngap: send NG Setup Failure failed", "err", err)
	}
}
