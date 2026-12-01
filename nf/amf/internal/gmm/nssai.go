// Copyright (c) 2026 MakeMyTechnology. All rights reserved.

// nssai.go — decoder for the NAS NSSAI information element value part
// (TS 24.501 §9.11.3.37): a sequence of S-NSSAI values, each coded as
// "the length and value part of S-NSSAI information element as
// specified in clause 9.11.2.8 starting with the second octet".
//
// Per §9.11.2.8 Table 9.11.2.8.1 the length selects the contents:
//
//	1 — SST
//	2 — SST + mapped HPLMN SST
//	4 — SST + SD
//	5 — SST + SD + mapped HPLMN SST
//	8 — SST + SD + mapped HPLMN SST + mapped HPLMN SD
//
// The mapped-HPLMN halves are parsed past but not surfaced — the NSSF
// selection input (TS 29.531 SliceInfoForRegistration.requestedNssai)
// carries the serving-PLMN S-NSSAI only.
package gmm

import (
	"encoding/hex"
	"fmt"
)

// ParseNSSAIValue decodes the value part of a Requested NSSAI IE into
// the NSSF-facing S-NSSAI list. Returns an error on any malformed
// S-NSSAI value — the caller treats a bad IE like an absent one
// (TS 24.501 §5.5.1.2.2: the requested NSSAI is optional; absent ⇒
// the AMF falls back to default/subscribed slice selection).
func ParseNSSAIValue(v []byte) ([]NssfSnssai, error) {
	var out []NssfSnssai
	for off := 0; off < len(v); {
		l := int(v[off])
		off++
		if l < 1 || off+l > len(v) {
			return nil, fmt.Errorf("gmm: S-NSSAI value length %d overruns IE (%d bytes left)", l, len(v)-off)
		}
		body := v[off : off+l]
		off += l
		s := NssfSnssai{SST: int(body[0])}
		switch l {
		case 1, 2: // SST [+ mapped HPLMN SST]
		case 4, 5, 8: // SST + SD [+ mapped HPLMN SST [+ mapped HPLMN SD]]
			s.SD = fmt.Sprintf("%02x%02x%02x", body[1], body[2], body[3])
		default:
			return nil, fmt.Errorf("gmm: reserved S-NSSAI contents length %d (TS 24.501 §9.11.2.8)", l)
		}
		out = append(out, s)
		// "The total number of S-NSSAI values in a requested NSSAI
		// shall not exceed eight" (§9.11.3.37 NOTE 1).
		if len(out) == 8 {
			break
		}
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("gmm: NSSAI IE with no S-NSSAI values")
	}
	return out, nil
}

// EncodeNSSAIValue renders the value part shared by Requested,
// Allowed, and Configured NSSAI IEs. Local TS 24.501 V19.6.2
// clauses 9.11.3.8/9.11.3.37 point each list entry to the S-NSSAI
// length/value encoding in clause 9.11.2.8: length 1 is SST only and
// length 4 is SST followed by the three-octet SD. The same clauses
// cap an NSSAI list at eight S-NSSAIs.
func EncodeNSSAIValue(snssais []NssfSnssai) ([]byte, error) {
	if len(snssais) == 0 {
		return nil, fmt.Errorf("gmm: cannot encode an empty NSSAI")
	}
	if len(snssais) > 8 {
		return nil, fmt.Errorf("gmm: NSSAI has %d S-NSSAIs, maximum is 8", len(snssais))
	}
	out := make([]byte, 0, len(snssais)*5)
	for _, snssai := range snssais {
		if snssai.SST < 1 || snssai.SST > 255 {
			return nil, fmt.Errorf("gmm: S-NSSAI SST %d is outside 1..255", snssai.SST)
		}
		if snssai.SD == "" {
			out = append(out, 1, byte(snssai.SST))
			continue
		}
		sd, err := hex.DecodeString(snssai.SD)
		if err != nil || len(sd) != 3 {
			return nil, fmt.Errorf("gmm: S-NSSAI SD %q must be exactly six hexadecimal digits", snssai.SD)
		}
		out = append(out, 4, byte(snssai.SST))
		out = append(out, sd...)
	}
	return out, nil
}
