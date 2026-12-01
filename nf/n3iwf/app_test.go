// Copyright (c) 2026 MakeMyTechnology. All rights reserved.

package n3iwf

import (
	"context"
	"crypto/rand"
	"net"
	"net/http"
	"testing"
	"time"

	"github.com/makemytechnology/mmt-studio-core/nf/n3iwf/ctx"
	"github.com/makemytechnology/mmt-studio-core/nf/n3iwf/ikev2"
)

// TestApp_LiveIKESAInit_EndToEnd builds the *whole* assembled N3IWF NF
// (app.New → lifecycle.Run), drives a real IKE_SA_INIT datagram through
// the kernel into the bound NWu socket, and proves:
//
//   - the assembly wires transport → handler → IKE state machine (a
//     well-formed IKE_SA_INIT response with a non-zero responder SPI
//     comes back, RFC 7296 §3.1);
//   - the SA is now live pod-local state (ctx.Default holds the UE) —
//     the Pattern-A posture the package doc describes;
//   - the probe /readyz reports ready when no AMF bridge is required.
//
// No AMF and no NAT-T/N3 are configured (IKENATPort=0), so the test
// needs only an ephemeral UDP/500-equivalent socket on loopback.
func TestApp_LiveIKESAInit_EndToEnd(t *testing.T) {
	app, err := New(Config{
		N3IWFIP:     "127.0.0.1",
		BindIP:      "127.0.0.1",
		IKEPort:     0, // ephemeral
		IKENATPort:  0, // no NAT-T / no N3 bind
		ProbeAddr:   "127.0.0.1:0",
		MetricsAddr: "127.0.0.1:0",
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}

	runCtx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- app.Run(runCtx) }()
	defer func() {
		cancel()
		select {
		case <-done:
		case <-time.After(3 * time.Second):
			t.Error("app.Run did not return after cancel")
		}
	}()

	ike, _, _ := app.NWuAddrs()
	if ike == "" {
		t.Fatal("no bound IKE address")
	}
	srvAddr, err := net.ResolveUDPAddr("udp", ike)
	if err != nil {
		t.Fatalf("resolve %q: %v", ike, err)
	}

	cli, err := net.DialUDP("udp", nil, srvAddr)
	if err != nil {
		t.Fatalf("DialUDP: %v", err)
	}
	defer cli.Close()

	// Synthesise a UE-side IKE_SA_INIT request (SA + KE + Nonce).
	var spii [8]byte
	if _, err := rand.Read(spii[:]); err != nil {
		t.Fatal(err)
	}
	dh, err := ikev2.NewDH(ikev2.DH_MODP_2048)
	if err != nil {
		t.Fatal(err)
	}
	_, pub, err := dh.GenerateLocal()
	if err != nil {
		t.Fatal(err)
	}
	nonce := make([]byte, 32)
	if _, err := rand.Read(nonce); err != nil {
		t.Fatal(err)
	}
	sa := &ikev2.SA{Proposals: []ikev2.Proposal{ikev2.IKEDefaultProposal()}}
	pls := []ikev2.Payload{
		{Type: ikev2.PayloadSA, Data: sa.Marshal()},
		{Type: ikev2.PayloadKE, Data: (&ikev2.KE{DHGroup: ikev2.DH_MODP_2048, Public: pub}).Marshal()},
		{Type: ikev2.PayloadNonce, Data: nonce},
	}
	body, first := ikev2.MarshalPayloads(pls)
	hdr := &ikev2.Header{
		SPIi: spii, NextPayload: first,
		ExchangeType: ikev2.ExchangeIKESAInit, Flags: ikev2.FlagInitiator,
		Length: uint32(ikev2.HeaderLen + len(body)),
	}
	msg := append(ikev2.MarshalHeader(hdr), body...)
	if _, err := cli.Write(msg); err != nil {
		t.Fatalf("Write: %v", err)
	}

	cli.SetReadDeadline(time.Now().Add(2 * time.Second))
	buf := make([]byte, 65535)
	n, err := cli.Read(buf)
	if err != nil {
		t.Fatalf("Read: %v", err)
	}
	respHdr, err := ikev2.ParseHeader(buf[:n])
	if err != nil {
		t.Fatalf("ParseHeader response: %v", err)
	}
	if respHdr.SPIi != spii {
		t.Errorf("response SPIi mismatch")
	}
	if !respHdr.IsResponse() || respHdr.ExchangeType != ikev2.ExchangeIKESAInit {
		t.Errorf("bad header: response=%v exchange=%d", respHdr.IsResponse(), respHdr.ExchangeType)
	}
	if respHdr.SPIr == ([8]byte{}) {
		t.Errorf("responder SPI is zero (RFC 7296 §3.1 violation)")
	}

	// The SA is now live pod-local state (Pattern A): the handler
	// stores it in the process-wide ctx.Default.
	if u := ctx.Default.LookupBySPIi(spii); u == nil {
		t.Fatalf("ctx.Default missing UE after live IKE_SA_INIT")
	} else if u.State != ctx.StateIKEInit {
		t.Errorf("UE state = %s, want %s", u.State, ctx.StateIKEInit)
	}

	// Probe readiness: no AMF configured ⇒ ready.
	resp, err := http.Get("http://" + app.ProbeAddr() + "/readyz")
	if err != nil {
		t.Fatalf("GET /readyz: %v", err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Errorf("/readyz = %d, want 200", resp.StatusCode)
	}
}
