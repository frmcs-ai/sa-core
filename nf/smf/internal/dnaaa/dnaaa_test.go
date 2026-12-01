// Copyright (c) 2026 MakeMyTechnology. All rights reserved.

package dnaaa

import (
	"bytes"
	"context"
	"net/http/httptest"
	"testing"
)

// --- EAP framing (RFC 3748 §4) ------------------------------------------------

func TestEAPPacket_RoundTrip(t *testing.T) {
	in := &Packet{Code: CodeRequest, Identifier: 7, Type: TypeMD5Challenge, TypeData: []byte{16, 1, 2, 3}}
	raw := in.Encode()
	// §4.1: Length covers the whole packet.
	if len(raw) != 9 || raw[2] != 0 || raw[3] != 9 {
		t.Fatalf("encoded = %x, want 9-byte packet with Length=9", raw)
	}
	out, err := Decode(raw)
	if err != nil {
		t.Fatalf("decode: %v", err)
	}
	if out.Code != in.Code || out.Identifier != in.Identifier || out.Type != in.Type || !bytes.Equal(out.TypeData, in.TypeData) {
		t.Fatalf("round-trip mismatch: %+v vs %+v", out, in)
	}
}

func TestEAPSuccessFailure_FourOctets(t *testing.T) {
	// RFC 3748 §4.2: Success/Failure packets are exactly 4 octets.
	s := Success(3)
	if !bytes.Equal(s, []byte{CodeSuccess, 3, 0, 4}) {
		t.Fatalf("Success = %x", s)
	}
	f := Failure(9)
	if !bytes.Equal(f, []byte{CodeFailure, 9, 0, 4}) {
		t.Fatalf("Failure = %x", f)
	}
	for _, raw := range [][]byte{s, f} {
		p, err := Decode(raw)
		if err != nil || p.TypeData != nil {
			t.Fatalf("decode %x: %v %+v", raw, err, p)
		}
	}
}

func TestEAPDecode_Malformed(t *testing.T) {
	cases := [][]byte{
		nil,
		{1, 1, 0},          // < 4 octets
		{1, 1, 0, 99, 4},   // Length exceeds buffer
		{1, 1, 0, 4},       // Request with Length 4 (no Type field)
		{9, 1, 0, 4},       // unknown code
		{1, 1, 0, 3, 4, 0}, // Length < 4
	}
	for _, raw := range cases {
		if _, err := Decode(raw); err == nil {
			t.Fatalf("Decode(%x) accepted malformed packet", raw)
		}
	}
}

func TestMD5Challenge_TypeData(t *testing.T) {
	ch := []byte{0xA, 0xB, 0xC, 0xD}
	raw := MD5ChallengeRequest(1, ch, "srv")
	p, err := Decode(raw)
	if err != nil || p.Type != TypeMD5Challenge {
		t.Fatalf("decode: %v type=%d", err, p.Type)
	}
	val, name, err := ParseMD5TypeData(p.TypeData)
	if err != nil || !bytes.Equal(val, ch) || name != "srv" {
		t.Fatalf("parse: %v %x %q", err, val, name)
	}
}

// --- client ↔ reference server ------------------------------------------------

func startPair(t *testing.T, cfg ServerConfig) *Client {
	t.Helper()
	srv := httptest.NewServer(NewServer(cfg))
	t.Cleanup(srv.Close)
	cli, err := New(Config{Endpoint: srv.URL})
	if err != nil {
		t.Fatalf("client: %v", err)
	}
	return cli
}

// answer computes the UE-side MD5-Challenge response for the given
// EAP-Request (the fake UE's upper layers).
func answer(t *testing.T, secret string, eapReq []byte) []byte {
	t.Helper()
	p, err := Decode(eapReq)
	if err != nil || p.Code != CodeRequest || p.Type != TypeMD5Challenge {
		t.Fatalf("not an MD5-Challenge request: %v %+v", err, p)
	}
	ch, _, err := ParseMD5TypeData(p.TypeData)
	if err != nil {
		t.Fatalf("parse challenge: %v", err)
	}
	return MD5ChallengeResponse(p.Identifier, secret, ch, "ue")
}

func TestEAPMD5_SuccessRoundTrip(t *testing.T) {
	cli := startPair(t, ServerConfig{
		Users:             map[string]string{"imsi-1": "s3cret"},
		AuthorizationData: map[string]string{"dnProfile": "gold"},
	})
	ctx := context.Background()

	ex, err := cli.Start(ctx, "imsi-1", "", "corp", "10.45.0.1")
	if err != nil || ex.Result != ResultChallenge || ex.SessionID == "" {
		t.Fatalf("start: %v %+v", err, ex)
	}
	ex2, err := cli.Continue(ctx, ex.SessionID, answer(t, "s3cret", ex.EAP))
	if err != nil || ex2.Result != ResultSuccess {
		t.Fatalf("continue: %v %+v", err, ex2)
	}
	p, err := Decode(ex2.EAP)
	if err != nil || p.Code != CodeSuccess {
		t.Fatalf("final packet: %v %+v", err, p)
	}
	if ex2.AuthorizationData["dnProfile"] != "gold" {
		t.Fatalf("authorization data = %v", ex2.AuthorizationData)
	}
}

func TestEAPMD5_WrongSecretFails(t *testing.T) {
	cli := startPair(t, ServerConfig{Users: map[string]string{"imsi-1": "s3cret"}})
	ctx := context.Background()

	ex, err := cli.Start(ctx, "imsi-1", "", "corp", "")
	if err != nil {
		t.Fatalf("start: %v", err)
	}
	ex2, err := cli.Continue(ctx, ex.SessionID, answer(t, "wrong", ex.EAP))
	if err != nil || ex2.Result != ResultFailure {
		t.Fatalf("continue: %v %+v", err, ex2)
	}
	if p, err := Decode(ex2.EAP); err != nil || p.Code != CodeFailure {
		t.Fatalf("final packet: %v %+v", err, p)
	}
}

func TestEAPMD5_UnknownIdentityChallengedThenFails(t *testing.T) {
	// The server never reveals identity validity at Start — it
	// challenges, then fails the response.
	cli := startPair(t, ServerConfig{Users: map[string]string{"imsi-1": "s3cret"}})
	ctx := context.Background()

	ex, err := cli.Start(ctx, "imsi-unknown", "", "corp", "")
	if err != nil || ex.Result != ResultChallenge {
		t.Fatalf("start: %v %+v", err, ex)
	}
	ex2, err := cli.Continue(ctx, ex.SessionID, answer(t, "anything", ex.EAP))
	if err != nil || ex2.Result != ResultFailure {
		t.Fatalf("continue: %v %+v", err, ex2)
	}
}

func TestEAPMD5_MultiRound(t *testing.T) {
	// TS 24.501 §6.3.1.1: "several rounds of exchange" — the server
	// runs two MD5-Challenge rounds with fresh Identifiers.
	cli := startPair(t, ServerConfig{Users: map[string]string{"imsi-1": "s3cret"}, Rounds: 2})
	ctx := context.Background()

	ex, err := cli.Start(ctx, "imsi-1", "", "corp", "")
	if err != nil || ex.Result != ResultChallenge {
		t.Fatalf("start: %v %+v", err, ex)
	}
	p1, _ := Decode(ex.EAP)
	ex2, err := cli.Continue(ctx, ex.SessionID, answer(t, "s3cret", ex.EAP))
	if err != nil || ex2.Result != ResultChallenge {
		t.Fatalf("round 2 expected another challenge: %v %+v", err, ex2)
	}
	p2, _ := Decode(ex2.EAP)
	if p2.Identifier == p1.Identifier {
		t.Fatalf("round 2 reused Identifier %d (RFC 3748 §4.1 wants a fresh one)", p2.Identifier)
	}
	ex3, err := cli.Continue(ctx, ex.SessionID, answer(t, "s3cret", ex2.EAP))
	if err != nil || ex3.Result != ResultSuccess {
		t.Fatalf("final: %v %+v", err, ex3)
	}
}
