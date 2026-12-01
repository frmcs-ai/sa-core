// Copyright (c) 2026 MakeMyTechnology. All rights reserved.

// Package ngap implements the AMF's NGAP (TS 38.413) signalling
// surface — the gNB-facing protocol carried over SCTP (TS 38.412).
//
// This package contains the transport listener, the per-association
// PDU dispatcher, and the procedure handlers. Procedure scope grows
// commit-by-commit; the AMF NG Setup slice ships only:
//
//   - the transport interface + TCP test-listener
//   - the NGAP wrapper-PDU envelope codec (in wire/)
//   - the NG Setup procedure (TS 38.413 §8.7.1)
//   - per-gNB context persisted in UDSF via platform/state
//
// SCTP transport (Linux raw-syscall path per TS 38.412) lands in a
// follow-up commit. Until then production uses TCP framing too; the
// project's "Linux only, no fallback" rule is honoured because the
// runtime never picks between transports — the caller (cmd/amf)
// always passes one explicit Listener implementation.
package ngap

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"strings"
	"sync"
)

// Listener is the accept-loop surface the NGAP server consumes. A
// concrete Listener wraps either an SCTP one-to-one socket
// (TS 38.412 §6) or — for in-process tests and pre-SCTP commits — a
// TCP socket using the framing documented on TCPListener.
type Listener interface {
	// Accept blocks until a new gNB association arrives or ctx is
	// cancelled. Returning ctx.Err() on cancellation is the contract.
	Accept(ctx context.Context) (IncomingConn, error)
	// Close shuts down the listener.
	Close() error
	// LocalAddr returns the bound address as a string. Mostly for
	// logging and so tests can read back the ephemeral port from ":0".
	LocalAddr() string
}

// IncomingConn is one accepted gNB association. NGAP messages flow
// over SCTP streams (TS 38.412 §7); stream 0 is the non-UE-associated
// signalling stream that carries NG Setup / Reset / Error Indication.
type IncomingConn interface {
	// Send writes one NGAP PDU on the given stream. Implementations
	// must serialise concurrent Send calls so the framing stays intact.
	Send(data []byte, stream int) error
	// Recv blocks until a full PDU arrives. Returns (nil, 0, io.EOF) on
	// clean peer close.
	Recv() ([]byte, int, error)
	// RemoteAddr is "host:port" of the peer (used for logs + the
	// gNB-IP key when no global RAN node ID is available yet).
	RemoteAddr() string
	// Close terminates the association.
	Close() error
}

// TCPListener is a test/dev transport that frames NGAP PDUs over a
// plain TCP socket. The framing matches the reference repo so test
// fixtures and stub gNBs stay portable:
//
//	+--------+-----------+----------+
//	| u32 BE | u16 BE    | payload  |
//	| length | stream-id | NGAP PDU |
//	+--------+-----------+----------+
//
// This is wire-format-compatible with nf/amf/ngap/wire NGAP
// PDUs — only the transport framing is TCP-specific. Production AMFs
// use NewSCTPListener (lifted from the reference in a follow-up
// commit); tests use this one explicitly.
type TCPListener struct {
	ln net.Listener
}

// NewTCPListener binds a TCP listener on addr. Pass ":0" in tests to
// let the kernel pick the port; call LocalAddr after to read it back.
func NewTCPListener(addr string) (*TCPListener, error) {
	if addr == "" {
		addr = ":0"
	}
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return nil, fmt.Errorf("ngap: bind tcp %q: %w", addr, err)
	}
	return &TCPListener{ln: ln}, nil
}

// Accept implements Listener.
func (l *TCPListener) Accept(ctx context.Context) (IncomingConn, error) {
	done := make(chan struct{})
	var c net.Conn
	var err error
	go func() {
		c, err = l.ln.Accept()
		close(done)
	}()
	select {
	case <-ctx.Done():
		_ = l.ln.Close()
		<-done
		return nil, ctx.Err()
	case <-done:
	}
	if err != nil {
		return nil, err
	}
	return &tcpConn{c: c}, nil
}

// Close stops accepting new connections.
func (l *TCPListener) Close() error { return l.ln.Close() }

// LocalAddr returns the bound address.
func (l *TCPListener) LocalAddr() string { return l.ln.Addr().String() }

// DialTCP is a helper for stub gNBs in tests: it dials the given addr
// and returns an IncomingConn-compatible client side.
func DialTCP(addr string) (IncomingConn, error) {
	c, err := net.Dial("tcp", addr)
	if err != nil {
		return nil, fmt.Errorf("ngap: dial tcp %q: %w", addr, err)
	}
	return &tcpConn{c: c}, nil
}

type tcpConn struct {
	c    net.Conn
	muTx sync.Mutex
}

func (c *tcpConn) Send(data []byte, stream int) error {
	c.muTx.Lock()
	defer c.muTx.Unlock()
	var hdr [6]byte
	binary.BigEndian.PutUint32(hdr[:4], uint32(len(data)))
	binary.BigEndian.PutUint16(hdr[4:], uint16(stream))
	if _, err := c.c.Write(hdr[:]); err != nil {
		return err
	}
	_, err := c.c.Write(data)
	return err
}

func (c *tcpConn) Recv() ([]byte, int, error) {
	var hdr [6]byte
	if _, err := io.ReadFull(c.c, hdr[:]); err != nil {
		if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
			return nil, 0, io.EOF
		}
		return nil, 0, err
	}
	size := binary.BigEndian.Uint32(hdr[:4])
	stream := int(binary.BigEndian.Uint16(hdr[4:]))
	if size == 0 {
		return nil, stream, nil
	}
	buf := make([]byte, size)
	if _, err := io.ReadFull(c.c, buf); err != nil {
		return nil, 0, err
	}
	return buf, stream, nil
}

func (c *tcpConn) RemoteAddr() string { return c.c.RemoteAddr().String() }
func (c *tcpConn) Close() error       { return c.c.Close() }

// PeerIP returns the IP part of an "host:port" remote-address string.
// Returns the input unchanged if it doesn't parse.
func PeerIP(addr string) string {
	a := addr
	if strings.HasPrefix(a, "[") {
		if i := strings.Index(a, "]"); i > 0 {
			return a[1:i]
		}
	}
	if i := strings.LastIndex(a, ":"); i >= 0 {
		return a[:i]
	}
	return a
}
