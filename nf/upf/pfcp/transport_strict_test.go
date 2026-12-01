package pfcp

import (
	"net"
	"testing"
	"time"

	gen "github.com/makemytechnology/mmt-studio-core/codecs/gen/pfcp"
	runtime "github.com/makemytechnology/pfcpgen/pkg/runtime"
)

func heartbeatFrame(t *testing.T, sequence uint32, follow bool) []byte {
	t.Helper()
	pdu, err := (&gen.HeartbeatRequest{SequenceNumber: sequence, RecoveryTimeStamp: gen.RecoveryTimeStamp{Value: 123}}).Encode()
	if err != nil {
		t.Fatal(err)
	}
	if follow {
		pdu[0] |= 0x04
	}
	return pdu
}

func TestTransportValidatesWholeFollowOnChainBeforeDispatch(t *testing.T) {
	transport, err := NewTransport("127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer transport.Close()
	var sequences []uint32
	transport.SetHandler(func(header *runtime.Header, payload []byte, _ *net.UDPAddr) {
		var req gen.HeartbeatRequest
		if err := req.Decode(payload); err != nil {
			t.Fatal(err)
		}
		if header.FollowOn {
			t.Fatal("independent frame retained FO")
		}
		sequences = append(sequences, header.SequenceNumber)
	})
	peer := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 9999}
	first, second := heartbeatFrame(t, 1, true), heartbeatFrame(t, 2, false)
	bad := append(append([]byte(nil), first...), second...)
	bad[len(first)+3]++
	transport.dispatch(bad, peer)
	if len(sequences) != 0 {
		t.Fatal("partially dispatched invalid FO chain")
	}
	transport.dispatch(append(first, second...), peer)
	if len(sequences) != 2 || sequences[0] != 1 || sequences[1] != 2 {
		t.Fatalf("sequences=%v", sequences)
	}
}

func TestTransportCorrelatesPeerAndResponseType(t *testing.T) {
	transport, err := NewTransport("127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer transport.Close()
	peer := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 9999}
	pending := &pendingRequest{seq: 22, peer: peer, pdu: heartbeatFrame(t, 22, false), ch: make(chan []byte, 1)}
	transport.pending[22] = pending
	pdu, err := (&gen.HeartbeatResponse{SequenceNumber: 22, RecoveryTimeStamp: gen.RecoveryTimeStamp{Value: 123}}).Encode()
	if err != nil {
		t.Fatal(err)
	}
	transport.dispatch(pdu, &net.UDPAddr{IP: peer.IP, Port: 9998})
	transport.dispatch(heartbeatFrame(t, 22, false), peer)
	if len(pending.ch) != 0 || transport.pending[22] != pending {
		t.Fatal("wrong peer or request consumed pending response")
	}
	transport.dispatch(pdu, peer)
	if len(pending.ch) != 1 || transport.pending[22] != nil {
		t.Fatal("valid response not correlated")
	}
}

func TestTransportRejectsLengthOverflowAndEncodesZeroSessionSEID(t *testing.T) {
	transport, err := NewTransport("127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer transport.Close()
	peer := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 9999}
	if _, err := transport.SendRequest(peer, EncodedMessage{MsgType: gen.MessageTypeSessionEstablishmentRequest, IEs: make([]byte, 65535)}); err == nil {
		t.Fatal("overflow request accepted")
	}
	if err := transport.SendResponse(peer, gen.MessageTypeSessionModificationResponse, 0, 1, make([]byte, 65535)); err == nil {
		t.Fatal("overflow response accepted")
	}
	if err := transport.SendResponse(peer, gen.MessageTypeSessionModificationResponse, 0, 1, nil); err != nil {
		t.Fatal(err)
	}
	entry := transport.respCache[respCacheKey{peer.String(), 1}]
	header, _, err := runtime.ParseHeader(entry.pdu)
	if err != nil || !header.HasSEID || header.SEID != 0 {
		t.Fatalf("zero session SEID header=%+v err=%v", header, err)
	}
}

func TestIdentifiableBadHeaderGetsInvalidLengthWithoutMutation(t *testing.T) {
	r := newRig(t)
	conn, err := net.DialUDP("udp", nil, r.upfAt)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	pdu, err := failureEstablishment().Encode()
	if err != nil {
		t.Fatal(err)
	}
	pdu[3]++ // Header remains identifiable; advertised message length is wrong.
	if _, err := conn.Write(pdu); err != nil {
		t.Fatal(err)
	}
	if err := conn.SetReadDeadline(time.Now().Add(time.Second)); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 2048)
	n, err := conn.Read(buf)
	if err != nil {
		t.Fatal(err)
	}
	_, offset, err := runtime.ParseHeader(buf[:n])
	if err != nil {
		t.Fatal(err)
	}
	var response gen.SessionEstablishmentResponse
	if err := response.Decode(buf[offset:n]); err != nil {
		t.Fatal(err)
	}
	if response.Cause.Value != CauseInvalidLength || r.hook.createSessions != 0 {
		t.Fatal("bad header was accepted or mutated state")
	}
}
