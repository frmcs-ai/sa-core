// Copyright (c) 2026 MakeMyTechnology. All rights reserved.

package ngap

import (
	"errors"
	"fmt"

	asnruntime "github.com/makemytechnology/asn1go/pkg/runtime"
	genngap "github.com/makemytechnology/mmt-studio-core/codecs/gen/ngap"
	"github.com/makemytechnology/mmt-studio-core/nf/amf/internal/gmm"
	"github.com/makemytechnology/mmt-studio-core/nf/amf/ngap/wire"
)

// procCodeInitialContextSetup is TS 38.413 §9.4 Table 9.4-1.
const procCodeInitialContextSetup = 14

// encodeInitialContextSetupRequest builds the initial UE context required
// before cryptographically protected radio bearers are established.
//
// TS 38.413 §9.2.2.1 mandatory IEs emitted here:
//   - AMF UE NGAP ID, RAN UE NGAP ID
//   - GUAMI
//   - Allowed NSSAI
//   - UE Security Capabilities
//   - Security Key (the initial K_gNB)
//
// The secured Registration Accept is carried in the optional NAS-PDU IE.
// Provisioned UE-AMBR is included so NG-RAN stores the authoritative
// subscription value before any later PDU-session resource setup. Every
// value is supplied by authenticated GMM state or AMF configuration; this
// encoder contains no identity, slice, rate, key, or capability default.
func (s *Server) encodeInitialContextSetupRequest(out *gmm.Outcome) ([]byte, error) {
	if out == nil || out.Kind != gmm.OutcomeInitialContextSetup {
		return nil, errors.New("ngap: Initial Context Setup requires matching GMM outcome")
	}
	if out.AMFUENGAPID == 0 || out.RANUENGAPID == 0 {
		return nil, errors.New("ngap: Initial Context Setup requires non-zero UE NGAP IDs")
	}
	if len(out.KgNB) != 32 {
		return nil, fmt.Errorf("ngap: Initial Context Setup K_gNB len=%d, want 32", len(out.KgNB))
	}
	if len(out.NASPDU) == 0 {
		return nil, errors.New("ngap: Initial Context Setup requires Registration Accept NAS-PDU")
	}
	if (out.UEAggregateMaximumBitRateUL == 0) != (out.UEAggregateMaximumBitRateDL == 0) {
		return nil, errors.New("ngap: Initial Context Setup UE-AMBR must provide both directions or neither")
	}
	if len(s.identity.ServedGUAMIs) == 0 {
		return nil, errors.New("ngap: Initial Context Setup requires a configured served GUAMI")
	}

	secCaps, err := ngapUESecurityCapabilitiesFromNAS(out.UESecurityCapability)
	if err != nil {
		return nil, err
	}
	allowed, err := ngapAllowedNSSAI(out.AllowedNSSAI)
	if err != nil {
		return nil, err
	}

	msg := &genngap.InitialContextSetupRequest{}
	add := func(id int64, crit genngap.Criticality, value genngap.InitialContextSetupRequestIEsValue) {
		msg.ProtocolIEs = append(msg.ProtocolIEs, genngap.InitialContextSetupRequestIEsEntry{
			Id: genngap.ProtocolIEID(id), Criticality: crit, Value: value,
		})
	}

	amfID := genngap.AMFUENGAPID(out.AMFUENGAPID)
	ranID := genngap.RANUENGAPID(out.RANUENGAPID)
	add(genngap.IdAMFUENGAPID, genngap.CriticalityReject, genngap.InitialContextSetupRequestIEsValue{
		Present: genngap.InitialContextSetupRequestIEsValuePresentAMFUENGAPID, AMFUENGAPID: &amfID,
	})
	add(genngap.IdRANUENGAPID, genngap.CriticalityReject, genngap.InitialContextSetupRequestIEsValue{
		Present: genngap.InitialContextSetupRequestIEsValuePresentRANUENGAPID, RANUENGAPID: &ranID,
	})

	// TS 38.413 §9.2.2.1 makes UE-AMBR conditional on a PDU Session
	// Resource Setup List. This registration-time request carries no such
	// list, so omit UE-AMBR only when subscription data is unavailable;
	// when provisioned, include both directions for NG-RAN to store.
	if out.UEAggregateMaximumBitRateUL != 0 {
		ambr := &genngap.UEAggregateMaximumBitRate{
			UEAggregateMaximumBitRateUL: genngap.BitRate(out.UEAggregateMaximumBitRateUL),
			UEAggregateMaximumBitRateDL: genngap.BitRate(out.UEAggregateMaximumBitRateDL),
		}
		add(genngap.IdUEAggregateMaximumBitRate, genngap.CriticalityReject, genngap.InitialContextSetupRequestIEsValue{
			Present:                   genngap.InitialContextSetupRequestIEsValuePresentUEAggregateMaximumBitRate,
			UEAggregateMaximumBitRate: ambr,
		})
	}

	g0 := s.identity.ServedGUAMIs[0]
	if len(g0.PLMN) != 3 || g0.AMFSetID > 1023 || g0.AMFPointer > 63 {
		return nil, errors.New("ngap: configured served GUAMI is outside TS 38.413 constraints")
	}
	guami := &genngap.GUAMI{
		PLMNIdentity: genngap.PLMNIdentity(append([]byte(nil), g0.PLMN...)),
		AMFRegionID:  genngap.AMFRegionID(asnruntime.BitString{Bytes: []byte{g0.AMFRegionID}, BitLength: 8}),
		AMFSetID:     genngap.AMFSetID(asnruntime.BitString{Bytes: []byte{byte(g0.AMFSetID >> 2), byte((g0.AMFSetID & 0x3) << 6)}, BitLength: 10}),
		AMFPointer:   genngap.AMFPointer(asnruntime.BitString{Bytes: []byte{g0.AMFPointer << 2}, BitLength: 6}),
	}
	add(genngap.IdGUAMI, genngap.CriticalityReject, genngap.InitialContextSetupRequestIEsValue{
		Present: genngap.InitialContextSetupRequestIEsValuePresentGUAMI, GUAMI: guami,
	})
	add(genngap.IdAllowedNSSAI, genngap.CriticalityReject, genngap.InitialContextSetupRequestIEsValue{
		Present: genngap.InitialContextSetupRequestIEsValuePresentAllowedNSSAI, AllowedNSSAI: &allowed,
	})
	add(genngap.IdUESecurityCapabilities, genngap.CriticalityReject, genngap.InitialContextSetupRequestIEsValue{
		Present:                genngap.InitialContextSetupRequestIEsValuePresentUESecurityCapabilities,
		UESecurityCapabilities: secCaps,
	})
	key := genngap.SecurityKey(asnruntime.BitString{Bytes: append([]byte(nil), out.KgNB...), BitLength: 256})
	add(genngap.IdSecurityKey, genngap.CriticalityReject, genngap.InitialContextSetupRequestIEsValue{
		Present: genngap.InitialContextSetupRequestIEsValuePresentSecurityKey, SecurityKey: &key,
	})
	nas := genngap.NASPDU(append([]byte(nil), out.NASPDU...))
	add(genngap.IdNASPDU, genngap.CriticalityIgnore, genngap.InitialContextSetupRequestIEsValue{
		Present: genngap.InitialContextSetupRequestIEsValuePresentNASPDU, NASPDU: &nas,
	})

	inner, err := msg.MarshalAPER()
	if err != nil {
		return nil, fmt.Errorf("ngap: marshal InitialContextSetupRequest: %w", err)
	}
	return wire.Encode(&wire.Envelope{
		Type: wire.InitiatingMessage, ProcedureCode: procCodeInitialContextSetup,
		Criticality: wire.CriticalityReject, Value: inner,
	})
}

// ngapUESecurityCapabilitiesFromNAS maps every NAS capability bit into
// the corresponding 16-bit NGAP bitmap. TS 38.413 §9.3.1.86 specifies
// that NAS EA/IA bit zero (the null algorithm) is implicit in NGAP and
// NAS bits for algorithms 1..7 shift one position toward the NGAP MSB.
func ngapUESecurityCapabilitiesFromNAS(raw []byte) (*genngap.UESecurityCapabilities, error) {
	if len(raw) < 2 {
		return nil, errors.New("ngap: UE Security Capability is absent or shorter than two content octets")
	}
	bitmap := func(nasOctet byte) asnruntime.BitString {
		return asnruntime.BitString{Bytes: []byte{nasOctet << 1, 0}, BitLength: 16}
	}
	eutraEnc, eutraInt := byte(0), byte(0)
	if len(raw) >= 4 {
		eutraEnc, eutraInt = raw[2], raw[3]
	}
	return &genngap.UESecurityCapabilities{
		NRencryptionAlgorithms:             genngap.NRencryptionAlgorithms(bitmap(raw[0])),
		NRintegrityProtectionAlgorithms:    genngap.NRintegrityProtectionAlgorithms(bitmap(raw[1])),
		EUTRAencryptionAlgorithms:          genngap.EUTRAencryptionAlgorithms(bitmap(eutraEnc)),
		EUTRAintegrityProtectionAlgorithms: genngap.EUTRAintegrityProtectionAlgorithms(bitmap(eutraInt)),
	}, nil
}

func ngapAllowedNSSAI(snssais []gmm.NssfSnssai) (genngap.AllowedNSSAI, error) {
	if len(snssais) == 0 || len(snssais) > 8 {
		return nil, fmt.Errorf("ngap: Allowed NSSAI count=%d, want 1..8", len(snssais))
	}
	out := make(genngap.AllowedNSSAI, 0, len(snssais))
	for _, sn := range snssais {
		if sn.SST <= 0 || sn.SST > 255 {
			return nil, fmt.Errorf("ngap: Allowed NSSAI SST=%d outside 1..255", sn.SST)
		}
		item := genngap.AllowedNSSAIItem{SNSSAI: genngap.SNSSAI{SST: genngap.SST([]byte{byte(sn.SST)})}}
		if sn.SD != "" {
			sd := decodeSDHex(sn.SD)
			if len(sd) != 3 {
				return nil, fmt.Errorf("ngap: Allowed NSSAI SD %q is not six hexadecimal digits", sn.SD)
			}
			v := genngap.SD(sd)
			item.SNSSAI.SD = &v
		}
		out = append(out, item)
	}
	return out, nil
}

// handleInitialContextSetupOutcome consumes the NG-RAN response so a
// successful setup is an explicit operational event rather than an
// "unknown procedure" warning. Registration completion still occurs only
// when the separately protected NAS REGISTRATION COMPLETE is verified.
func (s *Server) handleInitialContextSetupOutcome(conn IncomingConn, env *wire.Envelope) {
	switch env.Type {
	case wire.SuccessfulOutcome:
		var resp genngap.InitialContextSetupResponse
		if err := resp.UnmarshalAPER(env.Value); err != nil {
			s.log.Error("ngap: InitialContextSetupResponse decode failed", "peer", conn.RemoteAddr(), "err", err)
			return
		}
		var amfID, ranID int64
		for i := range resp.ProtocolIEs {
			ie := &resp.ProtocolIEs[i]
			switch int64(ie.Id) {
			case int64(genngap.IdAMFUENGAPID):
				if ie.Value.AMFUENGAPID != nil {
					amfID = int64(*ie.Value.AMFUENGAPID)
				}
			case int64(genngap.IdRANUENGAPID):
				if ie.Value.RANUENGAPID != nil {
					ranID = int64(*ie.Value.RANUENGAPID)
				}
			}
		}
		s.log.Info("ngap: Initial Context Setup completed", "peer", conn.RemoteAddr(), "amfUeNgapId", amfID, "ranUeNgapId", ranID)
	case wire.UnsuccessfulOutcome:
		var failure genngap.InitialContextSetupFailure
		if err := failure.UnmarshalAPER(env.Value); err != nil {
			s.log.Error("ngap: InitialContextSetupFailure decode failed", "peer", conn.RemoteAddr(), "err", err)
			return
		}
		var amfID, ranID int64
		for i := range failure.ProtocolIEs {
			ie := &failure.ProtocolIEs[i]
			if ie.Value.AMFUENGAPID != nil {
				amfID = int64(*ie.Value.AMFUENGAPID)
			}
			if ie.Value.RANUENGAPID != nil {
				ranID = int64(*ie.Value.RANUENGAPID)
			}
		}
		s.log.Error("ngap: Initial Context Setup failed", "peer", conn.RemoteAddr(), "amfUeNgapId", amfID, "ranUeNgapId", ranID)
	default:
		s.log.Warn("ngap: Initial Context Setup outcome has invalid message type", "peer", conn.RemoteAddr(), "type", env.Type.String())
	}
}
