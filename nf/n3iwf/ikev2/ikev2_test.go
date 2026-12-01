// Copyright (c) 2026 MakeMyTechnology. All rights reserved.

package ikev2

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"strings"
	"testing"
)

// ---- §3.1 IKE Header round-trip ----

func TestHeader_RoundTrip(t *testing.T) {
	h := &Header{
		SPIi:         [8]byte{1, 2, 3, 4, 5, 6, 7, 8},
		SPIr:         [8]byte{0, 0, 0, 0, 0, 0, 0, 0}, // §3.1: zero in IKE_SA_INIT request
		NextPayload:  PayloadSA,
		ExchangeType: ExchangeIKESAInit,
		Flags:        FlagInitiator,
		MessageID:    0,
		Length:       HeaderLen,
	}
	enc := MarshalHeader(h)
	if len(enc) != HeaderLen {
		t.Fatalf("MarshalHeader len = %d, want %d", len(enc), HeaderLen)
	}
	if enc[17] != VersionByte {
		t.Errorf("Version byte = 0x%02x, want 0x20 (RFC 7296 §3.1 MjVer=2)", enc[17])
	}
	got, err := ParseHeader(enc)
	if err != nil {
		t.Fatalf("ParseHeader: %v", err)
	}
	if got.SPIi != h.SPIi || got.SPIr != h.SPIr {
		t.Errorf("SPI mismatch: %+v vs %+v", got, h)
	}
	if got.NextPayload != h.NextPayload || got.ExchangeType != h.ExchangeType {
		t.Errorf("type mismatch: %+v vs %+v", got, h)
	}
	if !got.IsInitiator() {
		t.Errorf("Initiator flag not round-tripped (RFC 7296 §3.1)")
	}
	if got.IsResponse() {
		t.Errorf("Response flag spuriously set")
	}
}

func TestHeader_RejectsZeroSPIi(t *testing.T) {
	// §3.1 verbatim: "Initiator's SPI ... value MUST NOT be zero."
	buf := make([]byte, HeaderLen)
	buf[17] = VersionByte
	buf[18] = byte(ExchangeIKESAInit)
	if _, err := ParseHeader(buf); err == nil {
		t.Fatalf("ParseHeader accepted zero SPIi (RFC 7296 §3.1 violation)")
	}
}

func TestHeader_TooShort(t *testing.T) {
	if _, err := ParseHeader(make([]byte, HeaderLen-1)); err == nil {
		t.Fatalf("ParseHeader accepted truncated header")
	}
}

// ---- §3.2 Generic Payload Header chaining ----

func TestPayloadChain_RoundTrip(t *testing.T) {
	in := []Payload{
		{Type: PayloadSA, Data: []byte{0xAA, 0xBB}},
		{Type: PayloadKE, Data: []byte{0xCC, 0xDD, 0xEE}},
		{Type: PayloadNonce, Data: bytes.Repeat([]byte{0x42}, 32)},
	}
	enc, first := MarshalPayloads(in)
	if first != PayloadSA {
		t.Fatalf("first payload type = %d, want %d", first, PayloadSA)
	}
	out, err := ParsePayloads(enc, first)
	if err != nil {
		t.Fatalf("ParsePayloads: %v", err)
	}
	if len(out) != len(in) {
		t.Fatalf("got %d payloads, want %d", len(out), len(in))
	}
	for i := range in {
		if out[i].Type != in[i].Type || !bytes.Equal(out[i].Data, in[i].Data) {
			t.Errorf("payload %d mismatch", i)
		}
	}
}

func TestPayloadChain_RejectsReservedBitsSet(t *testing.T) {
	// §3.2: low 7 bits of the second octet (RESERVED) MUST be sent
	// as zero. Set them and check we reject.
	bad := []byte{0x00 /* next */, 0x40 /* RESERVED bit set */, 0x00, 0x04 /* len=4 */}
	if _, err := ParsePayloads(bad, PayloadSA); err == nil {
		t.Fatalf("ParsePayloads accepted RESERVED bits set")
	}
}

// ---- §3.3 SA / Proposal / Transform round-trip ----

func TestSA_DefaultProposal_RoundTrip(t *testing.T) {
	sa := &SA{Proposals: []Proposal{IKEDefaultProposal()}}
	enc := sa.Marshal()
	got, err := ParseSA(enc)
	if err != nil {
		t.Fatalf("ParseSA: %v", err)
	}
	if len(got.Proposals) != 1 {
		t.Fatalf("got %d proposals, want 1", len(got.Proposals))
	}
	p := got.Proposals[0]
	if p.Num != 1 || p.ProtocolID != ProtocolIKE {
		t.Errorf("proposal header wrong: num=%d proto=%d", p.Num, p.ProtocolID)
	}
	if len(p.Transforms) != 4 {
		t.Fatalf("got %d transforms, want 4 (ENCR/PRF/INTEG/DH)", len(p.Transforms))
	}
	// Verify ENCR transform has a Key Length attribute = 256 (TV).
	encrT := p.Transforms[0]
	if encrT.Type != TransformENCR || encrT.ID != ENCR_AES_CBC {
		t.Errorf("ENCR transform = %d/%d, want %d/%d",
			encrT.Type, encrT.ID, TransformENCR, ENCR_AES_CBC)
	}
	if len(encrT.Attributes) != 1 {
		t.Fatalf("ENCR attrs = %d, want 1", len(encrT.Attributes))
	}
	a := encrT.Attributes[0]
	if !a.IsTV || a.Type != AttrKeyLength || a.TVValue != 256 {
		t.Errorf("ENCR key-length attr wrong: %+v", a)
	}
}

func TestProposal_NumGreaterThanZero(t *testing.T) {
	// §3.3.1: "first Proposal in the initiator's SA payload MUST be
	// 1, and subsequent proposals MUST be one more than the previous."
	p := IKEDefaultProposal()
	if p.Num != 1 {
		t.Errorf("default proposal Num = %d, want 1", p.Num)
	}
}

// ---- §2.10 + RFC 3526 §3 DH MODP-2048 ----

func TestDH_MODP2048_KeyAgreement(t *testing.T) {
	d, err := NewDH(DH_MODP_2048)
	if err != nil {
		t.Fatalf("NewDH: %v", err)
	}
	// Two parties, each runs g^x and exchanges public values.
	xPriv, xPub, err := d.GenerateLocal()
	if err != nil {
		t.Fatalf("GenerateLocal x: %v", err)
	}
	yPriv, yPub, err := d.GenerateLocal()
	if err != nil {
		t.Fatalf("GenerateLocal y: %v", err)
	}
	if len(xPub) != 256 || len(yPub) != 256 {
		t.Errorf("MODP-2048 public values must be 256 octets (RFC 3526 §3); got x=%d y=%d",
			len(xPub), len(yPub))
	}
	xy, err := d.SharedSecret(xPriv, yPub)
	if err != nil {
		t.Fatalf("SharedSecret xy: %v", err)
	}
	yx, err := d.SharedSecret(yPriv, xPub)
	if err != nil {
		t.Fatalf("SharedSecret yx: %v", err)
	}
	if !bytes.Equal(xy, yx) {
		t.Errorf("DH shared secret asymmetric (RFC 7296 §2.10 violation)")
	}
	if len(xy) != 256 {
		t.Errorf("shared secret must be padded to modulus length 256 (RFC 7296 §2.14); got %d",
			len(xy))
	}
}

func TestDH_RejectsTrivialPubValues(t *testing.T) {
	d, _ := NewDH(DH_MODP_2048)
	priv, _, _ := d.GenerateLocal()

	// Public = 1 (trivial subgroup, RFC 6989).
	one := make([]byte, 256)
	one[255] = 1
	if _, err := d.SharedSecret(priv, one); err == nil {
		t.Errorf("DH accepted public = 1 (RFC 6989 violation)")
	}
}

// ---- §2.13 prf+ + §2.14 SKEYSEED ----

func TestPRF_HMACSHA256_OutLen(t *testing.T) {
	p, err := NewPRF(PRF_HMAC_SHA256)
	if err != nil {
		t.Fatalf("NewPRF: %v", err)
	}
	if p.Out() != sha256.Size {
		t.Errorf("HMAC-SHA256 PRF Out()=%d, want %d", p.Out(), sha256.Size)
	}
	got := p.PRF([]byte("key"), []byte("data"))
	if len(got) != sha256.Size {
		t.Errorf("PRF output length = %d, want %d", len(got), sha256.Size)
	}
}

func TestPRFPlus_Length(t *testing.T) {
	p, _ := NewPRF(PRF_HMAC_SHA256)
	stream, err := p.PRFPlus([]byte("k"), []byte("seed"), 100)
	if err != nil {
		t.Fatalf("PRFPlus: %v", err)
	}
	if len(stream) != 100 {
		t.Errorf("PRFPlus returned %d bytes, want 100", len(stream))
	}
}

func TestPRFPlus_RejectsOver255xOut(t *testing.T) {
	// §2.13: "The prf+ function is not defined beyond 255 times the
	// size of the prf function output."
	p, _ := NewPRF(PRF_HMAC_SHA256)
	if _, err := p.PRFPlus([]byte("k"), []byte("seed"), 255*sha256.Size+1); err == nil {
		t.Errorf("PRFPlus accepted request beyond 255 * out (RFC 7296 §2.13)")
	}
}

func TestPRFPlus_DeterministicChain(t *testing.T) {
	// Hand-derive T1 = prf(K, S | 0x01) and check first PRF.Out() bytes
	// of PRFPlus output match.
	p, _ := NewPRF(PRF_HMAC_SHA256)
	K, S := []byte("hello world"), []byte("seed")
	want := p.PRF(K, append(append([]byte{}, S...), 0x01))
	got, _ := p.PRFPlus(K, S, p.Out())
	if !bytes.Equal(got, want) {
		t.Errorf("first %d bytes of PRFPlus != prf(K, S|0x01) (RFC 7296 §2.13)\n got %x\nwant %x",
			p.Out(), got, want)
	}
}

func TestDeriveIKESAKeys_Layout(t *testing.T) {
	// SKEYSEED + prf+ split into 7 fields per §2.14. Just check the
	// returned key lengths agree with the requested sizes.
	p, _ := NewPRF(PRF_HMAC_SHA256)
	ni := bytes.Repeat([]byte{0x11}, 32)
	nr := bytes.Repeat([]byte{0x22}, 32)
	gIR := bytes.Repeat([]byte{0x33}, 256)
	spii := [8]byte{1, 2, 3, 4, 5, 6, 7, 8}
	spir := [8]byte{8, 7, 6, 5, 4, 3, 2, 1}

	// AUTH_HMAC_SHA256_128 has 32-byte key; AES-256-CBC has 32-byte key.
	keys, err := p.DeriveIKESAKeys(ni, nr, gIR, spii, spir, 32, 32)
	if err != nil {
		t.Fatalf("DeriveIKESAKeys: %v", err)
	}
	type expect struct {
		name string
		key  []byte
		want int
	}
	for _, e := range []expect{
		{"SK_d", keys.SK_d, p.Out()},
		{"SK_ai", keys.SK_ai, 32},
		{"SK_ar", keys.SK_ar, 32},
		{"SK_ei", keys.SK_ei, 32},
		{"SK_er", keys.SK_er, 32},
		{"SK_pi", keys.SK_pi, p.Out()},
		{"SK_pr", keys.SK_pr, p.Out()},
	} {
		if len(e.key) != e.want {
			t.Errorf("%s len = %d, want %d", e.name, len(e.key), e.want)
		}
	}
	// Two distinct directions per §2.14 ⇒ SK_ei != SK_er.
	if bytes.Equal(keys.SK_ei, keys.SK_er) {
		t.Errorf("SK_ei == SK_er — directions not separated (RFC 7296 §2.14)")
	}
}

// ---- §2.17 child-SA KEYMAT derivation ----

func TestDeriveChildSAKeys_NoPFS(t *testing.T) {
	// §2.17: KEYMAT = prf+(SK_d, Ni | Nr) when no PFS DH.
	p, _ := NewPRF(PRF_HMAC_SHA256)
	skD := bytes.Repeat([]byte{0xA5}, 32)
	ni := bytes.Repeat([]byte{0x11}, 16)
	nr := bytes.Repeat([]byte{0x22}, 16)
	keys, err := p.DeriveChildSAKeys(skD, ni, nr, nil, 32, 32)
	if err != nil {
		t.Fatalf("DeriveChildSAKeys: %v", err)
	}
	for _, e := range []struct {
		name string
		key  []byte
		want int
	}{
		{"SK_ei", keys.SK_ei, 32},
		{"SK_ai", keys.SK_ai, 32},
		{"SK_er", keys.SK_er, 32},
		{"SK_ar", keys.SK_ar, 32},
	} {
		if len(e.key) != e.want {
			t.Errorf("%s len = %d, want %d", e.name, len(e.key), e.want)
		}
	}
	// Two directions ⇒ SK_ei != SK_er, SK_ai != SK_ar.
	if bytes.Equal(keys.SK_ei, keys.SK_er) {
		t.Errorf("SK_ei == SK_er — directions not separated (RFC 7296 §2.17)")
	}
	if bytes.Equal(keys.SK_ai, keys.SK_ar) {
		t.Errorf("SK_ai == SK_ar — directions not separated (RFC 7296 §2.17)")
	}
}

func TestDeriveChildSAKeys_WithPFS(t *testing.T) {
	// §2.17 with PFS: KEYMAT = prf+(SK_d, g^ir(new) | Ni | Nr).
	// Same SK_d + nonces but different gIRNew ⇒ different keys.
	p, _ := NewPRF(PRF_HMAC_SHA256)
	skD := bytes.Repeat([]byte{0xA5}, 32)
	ni := bytes.Repeat([]byte{0x11}, 16)
	nr := bytes.Repeat([]byte{0x22}, 16)
	gIR1 := bytes.Repeat([]byte{0x77}, 256)
	gIR2 := bytes.Repeat([]byte{0x88}, 256)
	k1, _ := p.DeriveChildSAKeys(skD, ni, nr, gIR1, 32, 32)
	k2, _ := p.DeriveChildSAKeys(skD, ni, nr, gIR2, 32, 32)
	if bytes.Equal(k1.SK_ei, k2.SK_ei) {
		t.Errorf("PFS: same SK_ei across different gIR — KDF didn't include gIR")
	}
	// And distinct from no-PFS path on same nonces.
	knoP, _ := p.DeriveChildSAKeys(skD, ni, nr, nil, 32, 32)
	if bytes.Equal(k1.SK_ei, knoP.SK_ei) {
		t.Errorf("PFS path returns same KEYMAT as no-PFS — gIR not actually mixed in")
	}
}

func TestDeriveChildSAKeys_AEAD_NoIntegKeys(t *testing.T) {
	// AEAD ESP (RFC 5282) — integ key length is 0, encr keys are
	// the only KEYMAT slots populated.
	p, _ := NewPRF(PRF_HMAC_SHA256)
	skD := bytes.Repeat([]byte{0xA5}, 32)
	ni := bytes.Repeat([]byte{0x11}, 16)
	nr := bytes.Repeat([]byte{0x22}, 16)
	keys, err := p.DeriveChildSAKeys(skD, ni, nr, nil, 32, 0)
	if err != nil {
		t.Fatalf("DeriveChildSAKeys (AEAD): %v", err)
	}
	if len(keys.SK_ei) != 32 || len(keys.SK_er) != 32 {
		t.Errorf("AEAD: SK_e* lengths %d/%d, want 32/32", len(keys.SK_ei), len(keys.SK_er))
	}
	if keys.SK_ai != nil || keys.SK_ar != nil {
		t.Errorf("AEAD: SK_a* must be nil")
	}
}

func TestDeriveChildSAKeys_RejectsZeroLengths(t *testing.T) {
	p, _ := NewPRF(PRF_HMAC_SHA256)
	if _, err := p.DeriveChildSAKeys(bytes.Repeat([]byte{1}, 32),
		[]byte{1, 2, 3}, []byte{4, 5, 6}, nil, 0, 0); err == nil {
		t.Errorf("expected reject when both encr and integ key lengths are 0")
	}
}

// ---- §3.4 KE + §3.5 ID round-trip ----

func TestKE_RoundTrip(t *testing.T) {
	ke := &KE{DHGroup: DH_MODP_2048, Public: bytes.Repeat([]byte{0x77}, 256)}
	got, err := ParseKE(ke.Marshal())
	if err != nil {
		t.Fatalf("ParseKE: %v", err)
	}
	if got.DHGroup != DH_MODP_2048 {
		t.Errorf("DHGroup = %d, want %d", got.DHGroup, DH_MODP_2048)
	}
	if !bytes.Equal(got.Public, ke.Public) {
		t.Errorf("KE Public not preserved")
	}
}

func TestID_KeyID_RoundTrip(t *testing.T) {
	// TS 24.502 §7.3.2.1: UE sends IDi with ID_KEY_ID and "any
	// random number".
	id := &ID{Type: IDTypeKeyID, Data: []byte{0xDE, 0xAD, 0xBE, 0xEF}}
	got, err := ParseID(id.Marshal())
	if err != nil {
		t.Fatalf("ParseID: %v", err)
	}
	if got.Type != IDTypeKeyID || !bytes.Equal(got.Data, id.Data) {
		t.Errorf("ID round-trip mismatch: got %+v", got)
	}
}

// ---- §3.10 Notify round-trip ----

func TestNotify_RoundTrip(t *testing.T) {
	n := &Notify{ProtocolID: 0, Type: NotifyNATDetectionSourceIP, Data: []byte{1, 2, 3, 4}}
	got, err := ParseNotify(n.Marshal())
	if err != nil {
		t.Fatalf("ParseNotify: %v", err)
	}
	if got.Type != NotifyNATDetectionSourceIP {
		t.Errorf("type mismatch: %d", got.Type)
	}
	if !bytes.Equal(got.Data, n.Data) {
		t.Errorf("data mismatch")
	}
}

// ---- §3.9 Nonce length bounds ----

func TestNonce_RejectsTooShort(t *testing.T) {
	// §3.9: "size of the Nonce Data MUST be between 16 and 256 octets,
	// inclusive."
	if _, err := ParseNonce(bytes.Repeat([]byte{1}, 15)); err == nil {
		t.Errorf("ParseNonce accepted 15-byte nonce (RFC 7296 §3.9)")
	}
	if _, err := ParseNonce(bytes.Repeat([]byte{1}, 257)); err == nil {
		t.Errorf("ParseNonce accepted 257-byte nonce (RFC 7296 §3.9)")
	}
}

// ---- Fuzz-style: malformed truncated data ----

func TestParse_TruncatedDoesNotPanic(t *testing.T) {
	for _, sz := range []int{0, 1, 4, 7, HeaderLen - 1} {
		_, _ = ParseHeader(make([]byte, sz))
		_, _ = ParsePayloads(make([]byte, sz), PayloadSA)
		_, _ = ParseKE(make([]byte, sz))
		_, _ = ParseID(make([]byte, sz))
		_, _ = ParseNotify(make([]byte, sz))
		_, _ = ParseAuth(make([]byte, sz))
	}
}

// helper used in some debug paths.
func _hex(b []byte) string { return strings.ToUpper(hex.EncodeToString(b)) }
