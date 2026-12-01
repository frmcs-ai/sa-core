// Copyright (c) 2026 MakeMyTechnology. All rights reserved.

package server

import (
	"strings"

	common "github.com/makemytechnology/mmt-studio-core/codecs/gen/sbi/common"
)

// taiFromUELocation renders the TS 29.571 §5.4.4.4 UserLocation the AMF
// sent into the "<mcc><mnc>-<tac>" token a UPF's service area is
// configured with (upfpool.UPF.ServiceArea).
//
// # WHY A TOKEN AND NOT A STRUCT
//
// The service area is operator configuration — a list of TAIs written
// by hand into a UPF's NRF profile — so it is a string on one side of
// the comparison whatever happens. Normalising the wire form to the
// SAME string, once, at the edge, means the selection hot path is a
// string compare and there is exactly one place where the two
// renderings can disagree.
//
// Returns "" when there is no usable TAI, which SelectAt treats as
// "no locality preference" — the behaviour that existed before the IE
// did. A partially-decoded TAI must never become a token: it would
// match nothing and silently disable locality for that session, which
// looks identical to a topology gap and is not.
func taiFromUELocation(loc *common.UserLocation) string {
	if loc == nil || loc.NrLocation == nil {
		return ""
	}
	tai := loc.NrLocation.Tai
	if tai.PlmnId.Mcc == "" || tai.PlmnId.Mnc == "" || tai.Tac == "" {
		return ""
	}
	// Lowercase both halves: the TAC is hex and the spec pattern
	// accepts either case, so an operator writing "00A1" and a RAN
	// sending "00a1" must not become a cache of one-off mismatches.
	return strings.ToLower(tai.PlmnId.Mcc + tai.PlmnId.Mnc + "-" + tai.Tac)
}
