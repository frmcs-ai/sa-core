// Copyright (c) 2026 MakeMyTechnology. All rights reserved.

package ikev2

import (
	"bytes"
	"crypto/rand"
	"testing"
)

// ---- §3.14 SK round-trip ----

func newTestSuite(t *testing.T) *CipherSuite {
	t.Helper()
	encKey := make([]byte, 32) // AES-256
	intKey := make([]byte, 32) // SHA-256 HMAC
	if _, err := rand.Read(encKey); err != nil {
		t.Fatal(err)
	}
	if _, err := rand.Read(intKey); err != nil {
		t.Fatal(err)
	}
	suite, err := NewAESCBC_HMACSHA256_128(encKey, intKey)
	if err != nil {
		t.Fatalf("NewAESCBC_HMACSHA256_128: %v", err)
	}
	return suite
}

func TestSK_RoundTrip(t *testing.T) {
	suite := newTestSuite(t)
	hdr := Header{
		SPIi:         [8]byte{1, 2, 3, 4, 5, 6, 7, 8},
		SPIr:         [8]byte{9, 10, 11, 12, 13, 14, 15, 16},
		ExchangeType: ExchangeIKEAuth,
		Flags:        FlagInitiator,
		MessageID:    1,
	}
	inner := []Payload{
		{Type: PayloadIDi, Data: []byte{
			byte(IDTypeKeyID), 0, 0, 0,
			0xDE, 0xAD, 0xBE, 0xEF,
		}},
		{Type: PayloadAUTH, Data: []byte{1, 0, 0, 0, 0xAA, 0xBB, 0xCC, 0xDD}},
		{Type: PayloadEAP, Data: []byte{2, 0x10, 0, 4 /* EAP Length */}},
	}

	msg, err := suite.EncryptedMessage(hdr, nil, inner)
	if err != nil {
		t.Fatalf("EncryptedMessage: %v", err)
	}

	// Parse it back.
	gotHdr, preceding, gotInner, err := suite.DecryptMessage(msg)
	if err != nil {
		t.Fatalf("DecryptMessage: %v", err)
	}
	if gotHdr.SPIi != hdr.SPIi || gotHdr.SPIr != hdr.SPIr ||
		gotHdr.MessageID != hdr.MessageID ||
		gotHdr.ExchangeType != hdr.ExchangeType {
		t.Errorf("header round-trip mismatch: %+v vs %+v", gotHdr, hdr)
	}
	if len(preceding) != 0 {
		t.Errorf("got %d preceding payloads, want 0", len(preceding))
	}
	if len(gotInner) != len(inner) {
		t.Fatalf("got %d inner payloads, want %d", len(gotInner), len(inner))
	}
	for i := range inner {
		if gotInner[i].Type != inner[i].Type ||
			!bytes.Equal(gotInner[i].Data, inner[i].Data) {
			t.Errorf("inner[%d] mismatch: got %+v want %+v", i,
				gotInner[i], inner[i])
		}
	}
}

func TestSK_TamperedICV_Rejected(t *testing.T) {
	suite := newTestSuite(t)
	hdr := Header{SPIi: [8]byte{1}, SPIr: [8]byte{2},
		ExchangeType: ExchangeIKEAuth, Flags: FlagInitiator, MessageID: 1}
	inner := []Payload{{Type: PayloadEAP, Data: []byte{2, 0x10, 0, 4}}}

	msg, err := suite.EncryptedMessage(hdr, nil, inner)
	if err != nil {
		t.Fatalf("EncryptedMessage: %v", err)
	}
	// Flip the last byte of the ICV.
	msg[len(msg)-1] ^= 0xFF
	if _, _, _, err := suite.DecryptMessage(msg); err == nil {
		t.Errorf("DecryptMessage accepted tampered ICV (RFC 7296 §3.14 violation)")
	}
}

func TestSK_TamperedCiphertext_Rejected(t *testing.T) {
	suite := newTestSuite(t)
	hdr := Header{SPIi: [8]byte{1}, SPIr: [8]byte{2},
		ExchangeType: ExchangeIKEAuth, Flags: FlagInitiator, MessageID: 1}
	inner := []Payload{{Type: PayloadEAP, Data: []byte{2, 0x10, 0, 4}}}

	msg, err := suite.EncryptedMessage(hdr, nil, inner)
	if err != nil {
		t.Fatalf("EncryptedMessage: %v", err)
	}
	// Flip a byte of ciphertext (somewhere in the middle of the
	// SK body — not the IV, not the ICV).
	mid := HeaderLen + PayloadHeaderLen + 16 + 4 // past hdr+SK-hdr+IV
	msg[mid] ^= 0x55
	if _, _, _, err := suite.DecryptMessage(msg); err == nil {
		t.Errorf("DecryptMessage accepted tampered ciphertext")
	}
}

func TestSK_WrongKey_Rejected(t *testing.T) {
	good := newTestSuite(t)
	hdr := Header{SPIi: [8]byte{1}, SPIr: [8]byte{2},
		ExchangeType: ExchangeIKEAuth, Flags: FlagInitiator, MessageID: 1}
	inner := []Payload{{Type: PayloadEAP, Data: []byte{2, 0x10, 0, 4}}}

	msg, err := good.EncryptedMessage(hdr, nil, inner)
	if err != nil {
		t.Fatalf("EncryptedMessage: %v", err)
	}
	// Decrypt with a different integrity key — must fail at ICV.
	otherInt := make([]byte, 32)
	otherInt[0] = 0xEE
	bad, err := NewAESCBC_HMACSHA256_128(good.EncrKey, otherInt)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, _, err := bad.DecryptMessage(msg); err == nil {
		t.Errorf("DecryptMessage accepted ciphertext with wrong integrity key")
	}
}

// ---- Padding alignment ----

func TestSK_PaddingAlignment(t *testing.T) {
	suite := newTestSuite(t)
	// Try inner payload sizes that span the aligned vs needing-padding cases.
	for _, n := range []int{0, 1, 8, 15, 16, 17, 31, 32, 200} {
		inner := []Payload{
			{Type: PayloadEAP, Data: bytes.Repeat([]byte{0xAA}, n)},
		}
		// Have to fix EAP length field for valid Parse — but our
		// SK round-trip doesn't recurse into EAP body validation, so
		// any bytes are fine.
		hdr := Header{
			SPIi: [8]byte{1, 2, 3, 4, 5, 6, 7, 8},
			SPIr: [8]byte{9, 0, 0, 0, 0, 0, 0, 0},
			ExchangeType: ExchangeIKEAuth, Flags: FlagInitiator, MessageID: 1,
		}
		msg, err := suite.EncryptedMessage(hdr, nil, inner)
		if err != nil {
			t.Fatalf("size=%d EncryptedMessage: %v", n, err)
		}
		// Total message size must allow the encrypted block (after
		// the SK generic header + IV) to be a multiple of BlockSize.
		skBodyStart := HeaderLen + PayloadHeaderLen + suite.BlockSize
		ctEnd := len(msg) - suite.ICVLen
		ctLen := ctEnd - skBodyStart
		if ctLen%suite.BlockSize != 0 {
			t.Errorf("size=%d ciphertext len %d not block-aligned",
				n, ctLen)
		}
		// Round-trip OK.
		_, _, gotInner, err := suite.DecryptMessage(msg)
		if err != nil {
			t.Fatalf("size=%d DecryptMessage: %v", n, err)
		}
		if !bytes.Equal(gotInner[0].Data, inner[0].Data) {
			t.Errorf("size=%d inner data not preserved", n)
		}
	}
}
