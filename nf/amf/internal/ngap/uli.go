// Copyright (c) 2026 MakeMyTechnology. All rights reserved.

// uli.go — decoding the NGAP User Location Information IE (TS 38.413
// §9.3.1.16) into the flat tuple the gmm layer persists. Only the
// userLocationInformationNR choice is consumed (NR-CGI §9.3.1.7 +
// TAI §9.3.3.11) — this core's RAN side is NR gNBs plus the N3IWF,
// and the N3IWF's userLocationInformationN3IWF choice (UE local IP +
// port) is not a cell identity, so it is deliberately not mapped.
package ngap

import (
	"fmt"

	genngap "github.com/makemytechnology/mmt-studio-core/codecs/gen/ngap"
	"github.com/makemytechnology/mmt-studio-core/nf/amf/internal/gmm"
)

// parseULINR flattens a decoded UserLocationInformation into
// gmm.ULIParams. Returns ok=false when the IE is absent, carries a
// non-NR choice, or is structurally short.
func parseULINR(uli *genngap.UserLocationInformation) (gmm.ULIParams, bool) {
	if uli == nil ||
		uli.Present != genngap.UserLocationInformationPresentUserLocationInformationNR ||
		uli.UserLocationInformationNR == nil {
		return gmm.ULIParams{}, false
	}
	nr := uli.UserLocationInformationNR
	nci, ok := nrCellIdentityHex(nr.NRCGI.NRCellIdentity)
	if !ok {
		return gmm.ULIParams{}, false
	}
	p := gmm.ULIParams{
		NRCellIDHex: nci,
		NRCGIPLMN:   append([]byte(nil), nr.NRCGI.PLMNIdentity...),
		TAIPLMN:     append([]byte(nil), nr.TAI.PLMNIdentity...),
		TAC:         append([]byte(nil), nr.TAI.TAC...),
	}
	return p, true
}

// nrCellIdentityHex renders the 36-bit NR Cell Identity bit string
// (TS 38.413 §9.3.1.7) as 9 lowercase hex chars — the TS 29.571
// NrCellId pattern ('^[A-Fa-f0-9]{9}$'). The bit string is
// left-aligned in 5 octets with 4 trailing pad bits; the 9 hex digits
// are therefore the first 4 bytes plus the high nibble of byte 5.
func nrCellIdentityHex(nci genngap.NRCellIdentity) (string, bool) {
	if nci.BitLength != 36 || len(nci.Bytes) < 5 {
		return "", false
	}
	b := nci.Bytes
	return fmt.Sprintf("%02x%02x%02x%02x%x", b[0], b[1], b[2], b[3], b[4]>>4), true
}

// NRCellIdentityBits builds the 36-bit NR Cell Identity bit string
// from a 9-hex-char NrCellId string — the encode-side inverse of
// nrCellIdentityHex, used by tests pinning the wire shape.
func NRCellIdentityBits(nciHex string) (genngap.NRCellIdentity, error) {
	if len(nciHex) != 9 {
		return genngap.NRCellIdentity{}, fmt.Errorf("ngap: NrCellId must be 9 hex chars, got %d", len(nciHex))
	}
	out := make([]byte, 5)
	for i, c := range []byte(nciHex) {
		v, ok := hexNibble(c)
		if !ok {
			return genngap.NRCellIdentity{}, fmt.Errorf("ngap: NrCellId char %q is not hex", c)
		}
		if i%2 == 0 {
			out[i/2] |= v << 4
		} else {
			out[i/2] |= v
		}
	}
	return genngap.NRCellIdentity{Bytes: out, BitLength: 36}, nil
}
