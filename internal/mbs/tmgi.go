// Copyright (c) 2026 MakeMyTechnology. All rights reserved.

// Package mbs is the spec-grounded core of 5G Multicast/Broadcast
// Services (5MBS, TS 23.247) — the group-communication delivery
// method behind FRMCS group calls (REC-to-all-trains, area voice).
// This slice provides the two data-plane-independent primitives an
// MB-SMF owns: TMGI allocation (TS 23.003 §15.2) and MBS Session
// context (TS 23.247 §7). The NGAP MBS Session Resource Setup, the
// Nmbsmf SBI surface and the MB-UPF shared-delivery tunnel are the
// remaining integration — this package is what they bind to.
package mbs

import (
	"fmt"

	common "github.com/makemytechnology/mmt-studio-core/codecs/gen/sbi/common"
)

// TMGI — Temporary Mobile Group Identity (TS 23.003 §15.2): a 3-octet
// MBMS Service ID scoped to a PLMN. It names an MBS session across
// the CN and RAN so many UEs receive one shared transmission.
type TMGI struct {
	// ServiceID is the 24-bit MBMS Service ID (0x000000–0xFFFFFF).
	ServiceID uint32
	// PLMN is the allocating PLMN (MCC + MNC).
	PLMN common.PlmnId
}

// String renders a stable, log-friendly form.
func (t TMGI) String() string {
	return fmt.Sprintf("TMGI-%06X@%s%s", t.ServiceID&0xFFFFFF, t.PLMN.Mcc, t.PLMN.Mnc)
}

// Encode renders the 6-octet TMGI (TS 23.003 §15.2 / TS 24.008
// §10.5.6.13): 3 octets MBMS Service ID (big-endian) followed by the
// 3-octet BCD PLMN identity.
func (t TMGI) Encode() ([]byte, error) {
	plmn, err := encodePLMN(t.PLMN.Mcc, t.PLMN.Mnc)
	if err != nil {
		return nil, err
	}
	sid := t.ServiceID & 0xFFFFFF
	return []byte{
		byte(sid >> 16), byte(sid >> 8), byte(sid),
		plmn[0], plmn[1], plmn[2],
	}, nil
}

// encodePLMN encodes MCC/MNC to the 3-octet BCD form (TS 24.008
// §10.5.1.13): MCC digits 1–3 and MNC digits 1–3, with MNC digit 3 =
// 0xF for a 2-digit MNC. MCC must be 3 digits, MNC 2 or 3.
func encodePLMN(mcc, mnc string) ([3]byte, error) {
	var out [3]byte
	if len(mcc) != 3 || (len(mnc) != 2 && len(mnc) != 3) {
		return out, fmt.Errorf("mbs: PLMN mcc=%q mnc=%q: mcc must be 3 digits, mnc 2 or 3", mcc, mnc)
	}
	d := func(b byte) (byte, error) {
		if b < '0' || b > '9' {
			return 0, fmt.Errorf("mbs: non-digit %q in PLMN", string(b))
		}
		return b - '0', nil
	}
	digits := make([]byte, 0, 6)
	for _, s := range []string{mcc, mnc} {
		for i := 0; i < len(s); i++ {
			v, err := d(s[i])
			if err != nil {
				return out, err
			}
			digits = append(digits, v)
		}
	}
	mcc1, mcc2, mcc3 := digits[0], digits[1], digits[2]
	var mnc1, mnc2, mnc3 byte
	if len(mnc) == 2 {
		mnc1, mnc2, mnc3 = digits[3], digits[4], 0xF
	} else {
		mnc1, mnc2, mnc3 = digits[3], digits[4], digits[5]
	}
	out[0] = mcc2<<4 | mcc1
	out[1] = mnc3<<4 | mcc3
	out[2] = mnc2<<4 | mnc1
	return out, nil
}
