// Copyright (c) 2026 MakeMyTechnology. All rights reserved.

package gmm

import (
	"encoding/hex"
	"strings"

	common "github.com/makemytechnology/mmt-studio-core/codecs/gen/sbi/common"
)

// userLocationFor renders the UE context's stored NR location as the
// TS 29.571 §5.4.4.4 UserLocation the SMF consumes on
// Nsmf_PDUSession_CreateSMContext (TS 29.502 §6.1.6.2.2 ueLocation).
//
// # WHY THIS CONVERSION EXISTS AT ALL
//
// The location arrives on N2 in TS 38.413 §9.3.1.16 shape — BCD PLMNs
// and raw TAC octets — and leaves on SBI in TS 29.571 shape: decimal
// MCC/MNC strings and hex TAC. Two encodings of the same fact, and the
// AMF is the only NF positioned to translate, because it is the only
// one that receives the N2 form.
//
// Returns nil when there is nothing usable to send. An IE carrying a
// half-decoded TAI would be worse than its absence: the SMF would
// prefer a UPF for a location the UE is not in, and locality-aware
// selection that is confidently wrong is harder to notice than
// selection that is simply blind.
func userLocationFor(u *UECtx) *common.UserLocation {
	if u == nil {
		return nil
	}
	mcc, mnc := bcdPLMN(u.TAIPLMN)
	if mcc == "" || mnc == "" || len(u.TAC) == 0 {
		return nil
	}
	// TS 29.571 Tai.tac is 4 or 6 hex characters (2- or 3-octet TAC);
	// NR uses 3 octets. Lowercase because the pattern accepts either
	// and a stable rendering keeps a service-area match a plain string
	// compare on both sides.
	tac := strings.ToLower(hex.EncodeToString(u.TAC))

	loc := &common.UserLocation{
		NrLocation: &common.NrLocation{
			Tai: common.Tai{
				PlmnId: common.PlmnId{Mcc: mcc, Mnc: mnc},
				Tac:    tac,
			},
		},
	}
	// The NCGI is REQUIRED in NrLocation, so a context with a TAI but
	// no cell identity cannot produce a valid NrLocation. That happens
	// — the TAI and the NR-CGI are separate IEs on N2 — and the right
	// answer is to omit the whole thing rather than emit a structure
	// the peer's schema rejects.
	cellMcc, cellMnc := bcdPLMN(u.NRCGIPLMN)
	if u.NRCellIDHex == "" || cellMcc == "" || cellMnc == "" {
		return nil
	}
	loc.NrLocation.Ncgi = common.Ncgi{
		PlmnId:   common.PlmnId{Mcc: cellMcc, Mnc: cellMnc},
		NrCellId: strings.ToLower(u.NRCellIDHex),
	}
	return loc
}
