// Copyright (c) 2026 MakeMyTechnology. All rights reserved.
//
//go:build linux

// SCTP transport for the N2 front door.
//
// THREE THINGS HERE ARE LOAD-BEARING AT SCALE. Each was a real defect in
// the first cut of this file, found by auditing against TS 38.412 and
// against the Go runtime rather than against a small live test:
//
//  1. MULTI-HOMING (TS 38.412 §7, RFC 4960 §5.1.2). N2 associations are
//     multi-homed: the endpoint advertises EVERY local address in INIT/
//     INIT-ACK, and SCTP fails over between paths without dropping the
//     association. A plain bind()/connect() advertises exactly one path,
//     so a NIC or subnet failure kills every association on that node —
//     unacceptable for an N2 entry tier. We use SCTP_SOCKOPT_BINDX_ADD
//     on the listener and SCTP_SOCKOPT_CONNECTX on the AMF side, so both
//     halves of the relay are genuinely multi-homed.
//
//  2. NETPOLL, NOT BLOCKING SYSCALLS. A goroutine parked in a raw
//     blocking recvmsg(2) holds an OS THREAD, not just a goroutine. The
//     relay needs two readers per association, so blocking I/O costs
//     2 OS threads per gNB — and Go's default thread ceiling is 10,000
//     (runtime.SetMaxThreads), i.e. a hard crash somewhere near 5,000
//     associations. That ceiling is invisible at 100 associations and
//     fatal at 10M. Every fd here is non-blocking and driven through
//     os.File.SyscallConn(), so the runtime parks readers on epoll and
//     an idle association costs a goroutine (~KBs), not a thread.
//
//  3. NEGOTIATED STREAM COUNTS. SCTP negotiates stream counts per
//     association, independently on each side of the relay. Relaying a
//     PDU that arrived on stream 40 onto an association that negotiated
//     16 streams is a silent send failure. We read SCTP_STATUS on both
//     sides and clamp, so a mismatch degrades to a working association
//     instead of a black hole.
//
// Buffers are pooled: a 64 KiB read buffer allocated per message would
// dominate GC at millions of associations.
package n2lb

import (
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"os"
	"strconv"
	"sync"
	"syscall"
	"unsafe"
)

// SCTP constants from the Linux kernel (lksctp-dev headers).
const (
	sctpSOL              = 132    // IPPROTO_SCTP
	sctpPPIDNGAP         = 60     // TS 38.412 §7
	sctpRtoInfo          = 0      // SCTP_RTOINFO
	sctpAssocInfo        = 1      // SCTP_ASSOCINFO
	sctpInitMsg          = 2      // SCTP_INITMSG
	sctpNodelay          = 3      // SCTP_NODELAY
	sctpDefaultSendParam = 10     // SCTP_DEFAULT_SEND_PARAM
	sctpStatus           = 14     // SCTP_STATUS
	sctpSNDRCV           = 1      // SCTP_SNDRCV cmsg type
	sctpMsgNotification  = 0x8000 // recvmsg flag: payload is a notification
	sctpBindxAdd         = 0x6001 // SCTP_SOCKOPT_BINDX_ADD
	sctpConnectx         = 110    // SCTP_SOCKOPT_CONNECTX
	maxPDU               = 65535
)

// numOStreams is requested in INIT on both sides. The relay can only
// preserve stream k if BOTH associations negotiated > k streams, so we
// ask for the same generous count each way and clamp to what we get.
const numOStreams = 64

// bufPool recycles the read buffer + ancillary space. At 10M
// associations a per-message 64 KiB allocation is pure GC pressure.
var bufPool = sync.Pool{New: func() any {
	b := make([]byte, maxPDU+256)
	return &b
}}

// Conn is one SCTP association with NGAP framing, driven through the Go
// netpoller so a parked reader costs a goroutine and not an OS thread.
type Conn struct {
	f       *os.File
	remote  string
	streams int // negotiated outbound streams (SCTP_STATUS)
	once    sync.Once
}

func (c *Conn) Remote() string { return c.remote }

// Streams is the negotiated outbound stream count for this association.
func (c *Conn) Streams() int { return c.streams }

func (c *Conn) Close() error {
	var err error
	c.once.Do(func() { err = c.f.Close() })
	return err
}

// Send writes one NGAP PDU on the given stream with PPID=60. The write
// is issued inside SyscallConn.Write, so a full send buffer parks this
// goroutine on the netpoller instead of spinning or blocking a thread.
func (c *Conn) Send(data []byte, stream int) error {
	if len(data) == 0 {
		return errors.New("sctp: empty payload")
	}
	// Clamp to what THIS association negotiated — see file header (3).
	if c.streams > 0 && stream >= c.streams {
		stream = stream % c.streams
	}
	var info [32]byte
	binary.LittleEndian.PutUint16(info[0:2], uint16(stream))
	binary.BigEndian.PutUint32(info[8:12], uint32(sctpPPIDNGAP))

	cmsgLen := syscall.CmsgLen(len(info))
	cmsg := make([]byte, cmsgLen)
	hdr := (*syscall.Cmsghdr)(unsafe.Pointer(&cmsg[0]))
	hdr.Level = sctpSOL
	hdr.Type = sctpSNDRCV
	hdr.SetLen(cmsgLen)
	copy(cmsg[syscall.CmsgLen(0):], info[:])

	rc, err := c.f.SyscallConn()
	if err != nil {
		return err
	}
	var opErr error
	err = rc.Write(func(fd uintptr) bool {
		iov := syscall.Iovec{Base: &data[0], Len: uint64(len(data))}
		msg := syscall.Msghdr{
			Iov: &iov, Iovlen: 1,
			Control: &cmsg[0], Controllen: uint64(len(cmsg)),
		}
		_, _, errno := syscall.Syscall(syscall.SYS_SENDMSG, fd,
			uintptr(unsafe.Pointer(&msg)), 0)
		if errno == syscall.EAGAIN || errno == syscall.EWOULDBLOCK {
			return false // not writable yet — park on the poller
		}
		if errno != 0 {
			opErr = errno
		}
		return true
	})
	if err != nil {
		return err
	}
	return opErr
}

// Recv returns the next NGAP PDU and the stream it arrived on.
// SCTP notifications are skipped; association loss surfaces as a read
// error, which tears the relay pair down.
func (c *Conn) Recv() ([]byte, int, error) {
	bp := bufPool.Get().(*[]byte)
	defer bufPool.Put(bp)
	whole := *bp
	buf, oob := whole[:maxPDU], whole[maxPDU:]

	rc, err := c.f.SyscallConn()
	if err != nil {
		return nil, 0, err
	}
	for {
		var (
			n, oobn, rflags int
			opErr           error
		)
		err = rc.Read(func(fd uintptr) bool {
			var e error
			n, oobn, rflags, _, e = recvmsg(int(fd), buf, oob)
			if e == syscall.EAGAIN || e == syscall.EWOULDBLOCK {
				return false // nothing readable — park on the poller
			}
			opErr = e
			return true
		})
		if err != nil {
			return nil, 0, err
		}
		if opErr != nil {
			return nil, 0, opErr
		}
		if n == 0 {
			return nil, 0, errors.New("sctp: peer closed")
		}
		if rflags&sctpMsgNotification != 0 {
			continue // notification, not payload
		}
		stream := 0
		if s, _, ok := parseSndrcv(oob[:oobn]); ok {
			stream = s
		}
		out := make([]byte, n) // caller owns this; pooled buf is reused
		copy(out, buf[:n])
		return out, stream, nil
	}
}

func recvmsg(fd int, p, oob []byte) (n, oobn, recvflags int, from syscall.Sockaddr, err error) {
	return syscall.Recvmsg(fd, p, oob, syscall.MSG_DONTWAIT)
}

func parseSndrcv(oob []byte) (stream, ppid int, ok bool) {
	msgs, err := syscall.ParseSocketControlMessage(oob)
	if err != nil {
		return 0, 0, false
	}
	for _, m := range msgs {
		if m.Header.Level != sctpSOL || m.Header.Type != sctpSNDRCV ||
			len(m.Data) < 12 {
			continue
		}
		return int(binary.LittleEndian.Uint16(m.Data[0:2])),
			int(binary.BigEndian.Uint32(m.Data[8:12])), true
	}
	return 0, 0, false
}

// newSCTPSocket creates a one-to-one SCTP socket with NGAP defaults.
func newSCTPSocket() (int, error) {
	fd, err := syscall.Socket(syscall.AF_INET, syscall.SOCK_STREAM, sctpSOL)
	if err != nil {
		return -1, fmt.Errorf("sctp: socket: %w", err)
	}
	fail := func(what string, e error) (int, error) {
		syscall.Close(fd)
		return -1, fmt.Errorf("sctp: %s: %v", what, e)
	}
	// SCTP_INITMSG: num_ostreams, max_instreams, max_attempts, max_init_timeo
	var initmsg [8]byte
	binary.LittleEndian.PutUint16(initmsg[0:2], numOStreams)
	binary.LittleEndian.PutUint16(initmsg[2:4], numOStreams)
	binary.LittleEndian.PutUint16(initmsg[4:6], 4)
	binary.LittleEndian.PutUint16(initmsg[6:8], 3000)
	if errno := setsockoptRaw(fd, sctpInitMsg, initmsg[:]); errno != 0 {
		return fail("SCTP_INITMSG", errno)
	}
	// PPID=60 as the socket default, so a send that somehow loses its
	// cmsg still carries the right PPID — strict peers ABORT otherwise.
	var sndrcv [32]byte
	binary.BigEndian.PutUint32(sndrcv[8:12], sctpPPIDNGAP)
	if errno := setsockoptRaw(fd, sctpDefaultSendParam, sndrcv[:]); errno != 0 {
		return fail("SCTP_DEFAULT_SEND_PARAM", errno)
	}
	// Nagle off: NGAP is request/response signalling and latency here is
	// on the call-setup path for every UE behind this association.
	var one [4]byte
	binary.LittleEndian.PutUint32(one[:], 1)
	if errno := setsockoptRaw(fd, sctpNodelay, one[:]); errno != 0 {
		return fail("SCTP_NODELAY", errno)
	}
	return fd, nil
}

func setsockoptRaw(fd, opt int, val []byte) syscall.Errno {
	_, _, errno := syscall.Syscall6(syscall.SYS_SETSOCKOPT, uintptr(fd),
		uintptr(sctpSOL), uintptr(opt), uintptr(unsafe.Pointer(&val[0])),
		uintptr(len(val)), 0)
	return errno
}

// packAddrs builds the packed sockaddr_in array bindx/connectx expect.
func packAddrs(addrs []string, port int) ([]byte, error) {
	const inSize = 16
	buf := make([]byte, 0, inSize*len(addrs))
	for _, a := range addrs {
		ip := net.ParseIP(a).To4()
		if ip == nil {
			return nil, fmt.Errorf("sctp: invalid IPv4 %q", a)
		}
		e := make([]byte, inSize)
		binary.LittleEndian.PutUint16(e[0:2], uint16(syscall.AF_INET))
		binary.BigEndian.PutUint16(e[2:4], uint16(port))
		copy(e[4:8], ip)
		buf = append(buf, e...)
	}
	return buf, nil
}

// negotiatedStreams reads SCTP_STATUS for the association's outbound
// stream count. struct sctp_status: assoc_id(4) state(4) rwnd(4)
// unackdata(2) penddata(2) instrms(2) outstrms(2) ...
func negotiatedStreams(fd int) int {
	buf := make([]byte, 152)
	l := uint32(len(buf))
	_, _, errno := syscall.Syscall6(syscall.SYS_GETSOCKOPT, uintptr(fd),
		uintptr(sctpSOL), uintptr(sctpStatus),
		uintptr(unsafe.Pointer(&buf[0])),
		uintptr(unsafe.Pointer(&l)), 0)
	if errno != 0 || l < 22 {
		return 0
	}
	return int(binary.LittleEndian.Uint16(buf[20:22])) // outstrms
}

// newConn wraps a connected/accepted fd: non-blocking + os.File so all
// subsequent I/O rides the netpoller (see file header (2)).
func newConn(fd int, remote string) (*Conn, error) {
	streams := negotiatedStreams(fd)
	if err := syscall.SetNonblock(fd, true); err != nil {
		syscall.Close(fd)
		return nil, fmt.Errorf("sctp: set nonblock: %w", err)
	}
	f := os.NewFile(uintptr(fd), "sctp:"+remote)
	if f == nil {
		syscall.Close(fd)
		return nil, errors.New("sctp: os.NewFile failed")
	}
	return &Conn{f: f, remote: remote, streams: streams}, nil
}

// Listener accepts gNB associations on the N2 port.
type Listener struct {
	fd int
	f  *os.File
}

// Listen binds the N2 SCTP port across ALL supplied local addresses
// (multi-homed per TS 38.412 §7 / RFC 4960 §5.1.2) with a deep accept
// backlog — a RAN restart returns thousands of associations at once and
// a shallow queue silently drops INITs, which the gNB sees as a connect
// timeout.
func Listen(addrs []string, port, backlog int) (*Listener, error) {
	if len(addrs) == 0 {
		addrs = []string{"0.0.0.0"}
	}
	fd, err := newSCTPSocket()
	if err != nil {
		return nil, err
	}
	if err := syscall.SetsockoptInt(fd, syscall.SOL_SOCKET,
		syscall.SO_REUSEADDR, 1); err != nil {
		syscall.Close(fd)
		return nil, err
	}
	// Primary bind, then bindx the remaining paths.
	primary := addrs[0]
	sa := &syscall.SockaddrInet4{Port: port}
	if primary != "" && primary != "0.0.0.0" {
		ip := net.ParseIP(primary).To4()
		if ip == nil {
			syscall.Close(fd)
			return nil, fmt.Errorf("sctp: bad bind addr %q", primary)
		}
		copy(sa.Addr[:], ip)
	}
	if err := syscall.Bind(fd, sa); err != nil {
		syscall.Close(fd)
		return nil, fmt.Errorf("sctp: bind %s:%d: %w", primary, port, err)
	}
	if len(addrs) > 1 {
		packed, perr := packAddrs(addrs[1:], port)
		if perr != nil {
			syscall.Close(fd)
			return nil, perr
		}
		if errno := setsockoptRaw(fd, sctpBindxAdd, packed); errno != 0 {
			syscall.Close(fd)
			return nil, fmt.Errorf("sctp: bindx %v: %v", addrs[1:], errno)
		}
	}
	if err := syscall.Listen(fd, backlog); err != nil {
		syscall.Close(fd)
		return nil, fmt.Errorf("sctp: listen: %w", err)
	}
	if err := syscall.SetNonblock(fd, true); err != nil {
		syscall.Close(fd)
		return nil, err
	}
	return &Listener{fd: fd, f: os.NewFile(uintptr(fd), "sctp-listener")}, nil
}

// Accept parks on the netpoller until a gNB association arrives.
func (l *Listener) Accept() (*Conn, error) {
	rc, err := l.f.SyscallConn()
	if err != nil {
		return nil, err
	}
	var (
		nfd   int
		sa    syscall.Sockaddr
		opErr error
	)
	err = rc.Read(func(fd uintptr) bool {
		nfd, sa, opErr = syscall.Accept4(int(fd), syscall.SOCK_NONBLOCK)
		if opErr == syscall.EAGAIN || opErr == syscall.EWOULDBLOCK {
			return false
		}
		return true
	})
	if err != nil {
		return nil, err
	}
	if opErr != nil {
		return nil, opErr
	}
	return newConn(nfd, sockaddrString(sa))
}

func (l *Listener) Close() error { return l.f.Close() }

// Dial originates a MULTI-HOMED association toward an AMF backend: all
// of the backend's addresses are handed to SCTP_SOCKOPT_CONNECTX so the
// association survives losing any one of them (RFC 4960 §5.1.2).
func Dial(hosts []string, port int) (*Conn, error) {
	if len(hosts) == 0 {
		return nil, errors.New("sctp: no backend address")
	}
	resolved, err := resolveAll(hosts)
	if err != nil {
		return nil, err
	}
	fd, err := newSCTPSocket()
	if err != nil {
		return nil, err
	}
	packed, err := packAddrs(resolved, port)
	if err != nil {
		syscall.Close(fd)
		return nil, err
	}
	// connectx sets up every path in one INIT. Done while the fd is
	// still blocking so the handshake completes here rather than
	// surfacing as EINPROGRESS to every caller.
	if errno := setsockoptRaw(fd, sctpConnectx, packed); errno != 0 {
		syscall.Close(fd)
		return nil, fmt.Errorf("sctp: connectx %v:%d: %v",
			resolved, port, errno)
	}
	return newConn(fd, net.JoinHostPort(resolved[0], strconv.Itoa(port)))
}

// resolveAll turns hostnames into every IPv4 they resolve to — a
// headless Service therefore yields one path per backend pod.
func resolveAll(hosts []string) ([]string, error) {
	var out []string
	for _, h := range hosts {
		if ip := net.ParseIP(h); ip != nil {
			if v4 := ip.To4(); v4 != nil {
				out = append(out, v4.String())
			}
			continue
		}
		ips, err := net.LookupIP(h)
		if err != nil {
			return nil, fmt.Errorf("sctp: resolve %s: %w", h, err)
		}
		for _, c := range ips {
			if v4 := c.To4(); v4 != nil {
				out = append(out, v4.String())
			}
		}
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("sctp: no IPv4 for %v", hosts)
	}
	return out, nil
}

func sockaddrString(sa syscall.Sockaddr) string {
	if s4, ok := sa.(*syscall.SockaddrInet4); ok {
		return net.JoinHostPort(net.IP(s4.Addr[:]).String(),
			strconv.Itoa(s4.Port))
	}
	return "unknown"
}
