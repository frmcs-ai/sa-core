// Copyright (c) 2026 MakeMyTechnology. All rights reserved.

package nassms

import "testing"

// rpDataSubmit8bit is a hand-built MO relay stack: RP-DATA (TS 24.011
// §8.2) carrying an SMS-SUBMIT (TS 23.040 §9.2.2.2) to "+123" with an
// 8-bit "Hi" body.
//
//	RP:  MTI=0x00(MO RP-DATA) Ref=0x42 OA-len=0 DA-len=0 UD-len=11
//	TPDU:first=0x01(SUBMIT) MR=0x00 DA=[3,0x91,0x21,0xF3] PID=0 DCS=0x04
//	     UDL=2 UD="Hi"
var rpDataSubmit8bit = []byte{
	0x00, 0x42, 0x00, 0x00, 0x0B,
	0x01, 0x00, 0x03, 0x91, 0x21, 0xF3, 0x00, 0x04, 0x02, 0x48, 0x69,
}

func TestDecodeUplink_8bit(t *testing.T) {
	dest, text, err := DecodeUplink(rpDataSubmit8bit)
	if err != nil {
		t.Fatalf("DecodeUplink: %v", err)
	}
	if dest != "+123" {
		t.Fatalf("destination = %q, want +123 (TS 23.040 §9.1.2.5 intl TOA)", dest)
	}
	if text != "Hi" {
		t.Fatalf("text = %q, want Hi", text)
	}
}

func TestDecodeRP_Fields(t *testing.T) {
	rp, err := DecodeRP(rpDataSubmit8bit)
	if err != nil {
		t.Fatalf("DecodeRP: %v", err)
	}
	if rp.MTI != RPDataMSToNet || rp.Reference != 0x42 {
		t.Fatalf("RP MTI=0x%02X ref=0x%02X, want MO/0x42", rp.MTI, rp.Reference)
	}
	if len(rp.UserData) != 11 {
		t.Fatalf("RP-UD len = %d, want 11", len(rp.UserData))
	}
}

func TestDecodeCP_Data(t *testing.T) {
	// CP-DATA (TS 24.011 §8.1): TI=3|PD=9 → 0x39, type=CP-DATA, LV RP-PDU.
	cp := append([]byte{0x39, CPData, byte(len(rpDataSubmit8bit))}, rpDataSubmit8bit...)
	msg, err := DecodeCP(cp)
	if err != nil {
		t.Fatalf("DecodeCP: %v", err)
	}
	if msg.TI != 3 || msg.MsgType != CPData {
		t.Fatalf("CP TI=%d type=0x%02X, want 3/CP-DATA", msg.TI, msg.MsgType)
	}
	dest, text, err := DecodeUplink(msg.UserData)
	if err != nil || dest != "+123" || text != "Hi" {
		t.Fatalf("relay via CP: dest=%q text=%q err=%v", dest, text, err)
	}
}

func TestDecodeUplink_RejectsNonSubmit(t *testing.T) {
	// RP-ACK (MTI=0x02) has no SMS-SUBMIT → DecodeUplink must reject.
	if _, _, err := DecodeUplink([]byte{RPAckMSToNet, 0x42}); err == nil {
		t.Fatal("DecodeUplink accepted an RP-ACK as MO data")
	}
}

func TestDecodeUserData_UCS2(t *testing.T) {
	// "€" in UCS-2 BE = 0x20AC (TS 23.038 §6.2.3).
	text, err := DecodeUserData("ucs2", 2, nil, []byte{0x20, 0xAC})
	if err != nil {
		t.Fatalf("DecodeUserData ucs2: %v", err)
	}
	if text != "€" {
		t.Fatalf("ucs2 decode = %q, want €", text)
	}
}
