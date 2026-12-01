// Copyright (c) 2026 MakeMyTechnology. All rights reserved.
//
//go:build linux

package ngap

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"unsafe"
)

// SCTP constants from the Linux kernel (lksctp-dev headers).
const (
	sctpSOL              = 132 // IPPROTO_SCTP
	sctpBindxAdd         = 0x6001
	sctpPPIDNGAP         = 60     // TS 38.412 §7
	sctpInitMsg          = 2      // SCTP_INITMSG socket option
	sctpRtoInfo          = 0      // SCTP_RTOINFO — per-association RTO params
	sctpAssocInfo        = 1      // SCTP_ASSOCINFO — peer params (path_max_retrans)
	sctpEvents           = 11     // SCTP_EVENTS — subscribe to notification cmsg
	sctpStatus           = 14     // SCTP_STATUS — read negotiated stream count
	sctpDefaultSendParam = 10     // SCTP_DEFAULT_SEND_PARAM
	sctpSNDRCV           = 1      // SCTP_SNDRCV cmsg type
	sctpMsgNotification  = 0x8000 // recvmsg flag: payload is an SCTP notification
)

// SCTPListenConfig tunes the SCTP listener. Every operational field is
// explicit; nf/amf/app.go supplies the validated operator profile.
type SCTPListenConfig struct {
	Addr                   string
	NumStreams             int
	Multihome              []string
	RTOInitialMs           uint32
	RTOMaxMs               uint32
	RTOMinMs               uint32
	AssocMaxRetx           uint16
	SendBufferBytes        int
	ReceiveBufferBytes     int
	ListenBacklog          int
	WildcardAutoIP         bool // when Addr is 0.0.0.0:N, single-home to a real iface IP
	AutoIPExcludedPrefixes []string
	AutoIPExcludedCIDRs    []string
}

// NewSCTPListener returns a real SCTP listener on Linux. The kernel
// SCTP module must be loaded (`modprobe sctp`). Unlike the reference
// repo's helper this does NOT silently fall back to TCP on SCTP
// failure — production AMF on K8s must run real SCTP or fail loudly
// so the deployment can be fixed.
//
// TS 38.412 §7: every NGAP DATA chunk MUST carry PPID=60. Strict
// peers ABORT the association on any other PPID, including PPID=0.
// We set SCTP_DEFAULT_SEND_PARAM PPID=60 at socket-bind time AND
// pass PPID=60 on every send via SCTP_SNDRCV cmsg.
//
// TS 38.412 §7 also reserves SCTP stream 0 for non-UE-associated
// signalling (NG Setup, NG Reset, Error Indication). UE-associated
// signalling uses streams 1..(N-1) hashed per UE. Stream count
// negotiation goes through SCTP_INITMSG.
func NewSCTPListener(cfg SCTPListenConfig) (Listener, error) {
	addr := cfg.Addr
	if addr == "" {
		return nil, errors.New("sctp: listener address is required")
	}
	if cfg.NumStreams < 2 || cfg.RTOInitialMs == 0 || cfg.RTOMaxMs == 0 ||
		cfg.RTOMinMs == 0 || cfg.AssocMaxRetx == 0 || cfg.SendBufferBytes <= 0 ||
		cfg.ReceiveBufferBytes <= 0 || cfg.ListenBacklog <= 0 {
		return nil, errors.New("sctp: streams, RTO, retransmit, socket-buffer and backlog settings must be explicit and positive")
	}
	host, port, err := parseSCTPAddr(addr)
	if err != nil {
		return nil, err
	}

	fd, err := syscall.Socket(syscall.AF_INET, syscall.SOCK_STREAM, sctpSOL)
	if err != nil {
		return nil, fmt.Errorf("sctp: socket(IPPROTO_SCTP) — load kernel module? modprobe sctp: %w", err)
	}
	syscall.CloseOnExec(fd)
	_ = syscall.SetsockoptInt(fd, syscall.SOL_SOCKET, syscall.SO_REUSEADDR, 1)

	// SCTP_INITMSG — negotiate stream count.
	want := uint16(cfg.NumStreams)
	var initmsg [8]byte
	binary.LittleEndian.PutUint16(initmsg[0:2], want)
	binary.LittleEndian.PutUint16(initmsg[2:4], want)
	if errno := setsockoptRaw(fd, sctpInitMsg, initmsg[:]); errno != 0 {
		slog.Default().Warn("ngap: SCTP_INITMSG failed; kernel default streams will apply",
			"errno", errno)
	}

	// SCTP_RTOINFO — per-association RTO.
	rtoInit := cfg.RTOInitialMs
	rtoMax := cfg.RTOMaxMs
	rtoMin := cfg.RTOMinMs
	var rto [16]byte
	binary.LittleEndian.PutUint32(rto[4:8], rtoInit)
	binary.LittleEndian.PutUint32(rto[8:12], rtoMax)
	binary.LittleEndian.PutUint32(rto[12:16], rtoMin)
	_ = setsockoptRaw(fd, sctpRtoInfo, rto[:])

	// SCTP_ASSOCINFO — raise asocmaxrxt so brief peer pauses don't
	// ABORT the association.
	asocMax := cfg.AssocMaxRetx
	var ap [20]byte
	binary.LittleEndian.PutUint16(ap[4:6], asocMax)
	_ = setsockoptRaw(fd, sctpAssocInfo, ap[:])

	// Buffer headroom for bursty UE signalling.
	_ = syscall.SetsockoptInt(fd, syscall.SOL_SOCKET, syscall.SO_SNDBUF, cfg.SendBufferBytes)
	_ = syscall.SetsockoptInt(fd, syscall.SOL_SOCKET, syscall.SO_RCVBUF, cfg.ReceiveBufferBytes)

	// SCTP_EVENTS — subscribe to data_io + state/association notifications.
	// Without data_io the kernel doesn't deliver the SCTP_SNDRCV cmsg
	// and we can't tell which stream a message came in on.
	var ev [11]byte
	ev[0] = 1 // data_io
	ev[1] = 1 // association_change
	ev[2] = 1 // peer_addr_change
	ev[3] = 1 // send_failed
	ev[4] = 1 // peer_error
	ev[5] = 1 // shutdown
	_ = setsockoptRaw(fd, sctpEvents, ev[:])

	// SCTP_DEFAULT_SEND_PARAM — fallback PPID=60 if any code path
	// later writes without an SCTP_SNDRCV cmsg.
	var dfl [32]byte
	binary.BigEndian.PutUint32(dfl[8:12], uint32(sctpPPIDNGAP))
	_ = setsockoptRaw(fd, sctpDefaultSendParam, dfl[:])

	// Bind. Wildcard auto-IP avoids the multi-homing INIT-ACK
	// hazard where the kernel advertises every local IPv4
	// (docker0/TUN/cni) and peers heartbeat over dead paths.
	bindHost := host
	if (host == "0.0.0.0" || host == "") && cfg.WildcardAutoIP {
		picked, pickErr := pickPrimaryIPv4(cfg.AutoIPExcludedPrefixes, cfg.AutoIPExcludedCIDRs)
		if pickErr != nil {
			syscall.Close(fd)
			return nil, pickErr
		}
		if picked != "" {
			bindHost = picked
		}
	}
	sa := &syscall.SockaddrInet4{Port: port}
	if bindHost != "" {
		ip := net.ParseIP(bindHost).To4()
		if ip == nil {
			syscall.Close(fd)
			return nil, fmt.Errorf("sctp: bad bind host %q", bindHost)
		}
		copy(sa.Addr[:], ip)
	}
	if err := syscall.Bind(fd, sa); err != nil {
		syscall.Close(fd)
		return nil, fmt.Errorf("sctp: bind %s:%d: %w", bindHost, port, err)
	}
	if len(cfg.Multihome) > 0 {
		if err := sctpBindx(fd, cfg.Multihome, port); err != nil {
			slog.Default().Warn("ngap: SCTP_BINDX_ADD failed; staying single-homed",
				"err", err, "extra", cfg.Multihome)
		}
	}
	if err := syscall.Listen(fd, cfg.ListenBacklog); err != nil {
		syscall.Close(fd)
		return nil, fmt.Errorf("sctp: listen: %w", err)
	}
	boundAddr := fmt.Sprintf("%s:%d", bindHost, port)
	slog.Default().Info("ngap: SCTP listening",
		"addr", boundAddr, "streams", want, "ppid", sctpPPIDNGAP)
	return &sctpListener{fd: fd, addr: boundAddr}, nil
}

// --- listener / connection ---

type sctpListener struct {
	fd   int
	addr string
}

func (l *sctpListener) Accept(ctx context.Context) (IncomingConn, error) {
	done := make(chan struct{})
	var nfd int
	var sa syscall.Sockaddr
	var aerr error
	go func() {
		nfd, sa, aerr = syscall.Accept(l.fd)
		close(done)
	}()
	select {
	case <-ctx.Done():
		// Linux: close(2) on a listening socket doesn't wake a
		// blocked Accept. shutdown(SHUT_RDWR) does.
		_ = syscall.Shutdown(l.fd, syscall.SHUT_RDWR)
		<-done
		_ = syscall.Close(l.fd)
		return nil, ctx.Err()
	case <-done:
	}
	if aerr != nil {
		return nil, aerr
	}
	remote := "unknown"
	if sa4, ok := sa.(*syscall.SockaddrInet4); ok {
		remote = fmt.Sprintf("%d.%d.%d.%d:%d",
			sa4.Addr[0], sa4.Addr[1], sa4.Addr[2], sa4.Addr[3], sa4.Port)
	}
	return &sctpConn{fd: nfd, remote: remote}, nil
}

func (l *sctpListener) Close() error {
	_ = syscall.Shutdown(l.fd, syscall.SHUT_RDWR)
	return syscall.Close(l.fd)
}
func (l *sctpListener) LocalAddr() string { return l.addr }

type sctpConn struct {
	fd     int
	remote string
	mu     sync.Mutex
}

func (c *sctpConn) Send(data []byte, stream int) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	return sctpSendMsg(c.fd, data, stream, sctpPPIDNGAP)
}

// Recv blocks until a DATA PDU arrives. SCTP notifications
// (association state changes, peer address updates, send failures)
// are logged and skipped — slice-1 SCTP doesn't drive an internal
// FSM, so the loss-of-association case is handled when Recv
// returns io.EOF on the next read.
func (c *sctpConn) Recv() ([]byte, int, error) {
	buf := make([]byte, 65536)
	oob := make([]byte, 256)
	for {
		n, oobn, recvflags, _, err := syscall.Recvmsg(c.fd, buf, oob, 0)
		if err != nil {
			return nil, 0, err
		}
		if n == 0 {
			return nil, 0, io.EOF
		}
		if recvflags&sctpMsgNotification != 0 {
			slog.Default().Debug("ngap: SCTP notification",
				"peer", c.remote, "bytes", n)
			continue
		}
		stream, ppid, haveCmsg := parseSCTPSndrcv(oob[:oobn])
		if !haveCmsg {
			// SCTP_EVENTS subscription didn't take or the kernel
			// stripped the cmsg — pass through rather than drop.
			return buf[:n], stream, nil
		}
		if ppid != sctpPPIDNGAP {
			slog.Default().Warn("ngap: SCTP RX dropped (wrong PPID per TS 38.412 §7)",
				"peer", c.remote, "ppid", ppid, "stream", stream, "bytes", n)
			continue
		}
		return buf[:n], stream, nil
	}
}

func (c *sctpConn) RemoteAddr() string { return c.remote }

func (c *sctpConn) Close() error {
	_ = syscall.Shutdown(c.fd, syscall.SHUT_RDWR)
	return syscall.Close(c.fd)
}

// --- low-level SCTP helpers ---

// sctpSendMsg sends data on a specific SCTP stream with PPID=60 via
// sendmsg + SCTP_SNDRCV cmsg.
//
// struct sctp_sndrcvinfo layout (Linux <linux/sctp.h>):
//
//	__u16 sinfo_stream     [offset 0]
//	__u16 sinfo_ssn        [offset 2]
//	__u16 sinfo_flags      [offset 4]
//	                       [2 bytes of alignment padding]
//	__u32 sinfo_ppid       [offset 8]
//	__u32 sinfo_context    [offset 12]
//	__u32 sinfo_timetolive [offset 16]
//	__u32 sinfo_tsn        [offset 20]
//	__u32 sinfo_cumtsn     [offset 24]
//	sctp_assoc_t assoc_id  [offset 28, 4 bytes, total 32]
func sctpSendMsg(fd int, data []byte, stream, ppid int) error {
	if len(data) == 0 {
		return errors.New("sctp: empty payload")
	}
	var info [32]byte
	binary.LittleEndian.PutUint16(info[0:2], uint16(stream))
	// PPID is carried network-byte-order; the kernel emits it verbatim.
	binary.BigEndian.PutUint32(info[8:12], uint32(ppid))

	cmsgLen := syscall.CmsgLen(len(info))
	cmsg := make([]byte, cmsgLen)
	hdr := (*syscall.Cmsghdr)(unsafe.Pointer(&cmsg[0]))
	hdr.Level = sctpSOL
	hdr.Type = sctpSNDRCV
	hdr.SetLen(cmsgLen)
	copy(cmsg[syscall.CmsgLen(0):], info[:])

	iov := syscall.Iovec{Base: &data[0], Len: uint64(len(data))}
	msg := syscall.Msghdr{
		Iov:        &iov,
		Iovlen:     1,
		Control:    &cmsg[0],
		Controllen: uint64(len(cmsg)),
	}
	_, _, errno := syscall.Syscall(syscall.SYS_SENDMSG, uintptr(fd),
		uintptr(unsafe.Pointer(&msg)), 0)
	if errno != 0 {
		return errno
	}
	return nil
}

// parseSCTPSndrcv extracts sinfo_stream + sinfo_ppid from the first
// SCTP_SNDRCV cmsg in the ancillary buffer.
func parseSCTPSndrcv(oob []byte) (stream, ppid int, ok bool) {
	msgs, err := syscall.ParseSocketControlMessage(oob)
	if err != nil {
		return 0, 0, false
	}
	for _, m := range msgs {
		if m.Header.Level != sctpSOL || m.Header.Type != sctpSNDRCV {
			continue
		}
		if len(m.Data) < 12 {
			continue
		}
		stream = int(binary.LittleEndian.Uint16(m.Data[0:2]))
		ppid = int(binary.BigEndian.Uint32(m.Data[8:12]))
		return stream, ppid, true
	}
	return 0, 0, false
}

// sctpBindx adds secondary local IPv4s to the listening socket via
// SCTP_SOCKOPT_BINDX_ADD (mirrors the libsctp sctp_bindx() helper).
// Used for multi-homing per TS 38.412 §7 / RFC 4960 §5.1.2.
func sctpBindx(fd int, addrs []string, port int) error {
	const inSize = 16
	buf := make([]byte, 0, inSize*len(addrs))
	for _, a := range addrs {
		ip := net.ParseIP(a).To4()
		if ip == nil {
			return fmt.Errorf("sctp: bindx: invalid IPv4 %q", a)
		}
		entry := make([]byte, inSize)
		binary.LittleEndian.PutUint16(entry[0:2], uint16(syscall.AF_INET))
		binary.BigEndian.PutUint16(entry[2:4], uint16(port))
		copy(entry[4:8], ip)
		buf = append(buf, entry...)
	}
	if errno := setsockoptRaw(fd, sctpBindxAdd, buf); errno != 0 {
		return errno
	}
	return nil
}

func setsockoptRaw(fd int, opt int, val []byte) syscall.Errno {
	if len(val) == 0 {
		return 0
	}
	_, _, errno := syscall.Syscall6(syscall.SYS_SETSOCKOPT, uintptr(fd),
		uintptr(sctpSOL), uintptr(opt),
		uintptr(unsafe.Pointer(&val[0])), uintptr(len(val)), 0)
	return errno
}

// pickPrimaryIPv4 returns the best non-loopback IPv4 after applying the
// operator-owned interface and network exclusions.
func pickPrimaryIPv4(excludedPrefixes, excludedCIDRs []string) (string, error) {
	excludedNetworks := make([]netip.Prefix, 0, len(excludedCIDRs))
	for _, raw := range excludedCIDRs {
		prefix, err := netip.ParsePrefix(strings.TrimSpace(raw))
		if err != nil {
			return "", fmt.Errorf("sctp: invalid auto-IP excluded CIDR %q: %w", raw, err)
		}
		excludedNetworks = append(excludedNetworks, prefix)
	}
	ifaces, err := net.Interfaces()
	if err != nil {
		return "", fmt.Errorf("sctp: list interfaces for auto-IP: %w", err)
	}
	for _, iface := range ifaces {
		if iface.Flags&net.FlagUp == 0 || iface.Flags&net.FlagLoopback != 0 {
			continue
		}
		name := iface.Name
		if hasAnyPrefix(name, excludedPrefixes...) {
			continue
		}
		addrs, _ := iface.Addrs()
		for _, a := range addrs {
			var ip net.IP
			switch v := a.(type) {
			case *net.IPNet:
				ip = v.IP
			case *net.IPAddr:
				ip = v.IP
			}
			ip = ip.To4()
			if ip == nil || ip.IsLoopback() || ip.IsLinkLocalUnicast() {
				continue
			}
			addr, ok := netip.AddrFromSlice(ip)
			if !ok {
				continue
			}
			excluded := false
			for _, prefix := range excludedNetworks {
				if prefix.Contains(addr) {
					excluded = true
					break
				}
			}
			if excluded {
				continue
			}
			return ip.String(), nil
		}
	}
	return "", nil
}

func parseSCTPAddr(addr string) (string, int, error) {
	host, portStr, err := net.SplitHostPort(addr)
	if err != nil {
		return "", 0, fmt.Errorf("sctp: invalid listener address %q: %w", addr, err)
	}
	if host == "" {
		host = "0.0.0.0"
	}
	if portStr == "" {
		return "", 0, errors.New("sctp: listener port is required")
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port < 1 || port > 65535 {
		return "", 0, fmt.Errorf("sctp: invalid listener port %q", portStr)
	}
	return host, port, nil
}

func hasAnyPrefix(s string, prefixes ...string) bool {
	for _, p := range prefixes {
		if len(s) >= len(p) && s[:len(p)] == p {
			return true
		}
	}
	return false
}
