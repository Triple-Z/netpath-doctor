//go:build linux

package probe

import (
	"encoding/binary"
	"net"
	"syscall"
	"unsafe"
)

// tcpInfoOpt is TCP_INFO from <linux/tcp.h>; the standard library has no
// constant for it.
const tcpInfoOpt = 11

// Byte offsets inside `struct tcp_info` (uapi/linux/tcp.h):
//
//	 0  u8  tcpi_state … tcpi_delivery_rate_app_limited (8 one-byte fields)
//	 8  u32 tcpi_rto
//	12  u32 tcpi_ato
//	16  u32 tcpi_snd_mss
//	20  u32 tcpi_rcv_mss
//	24  u32 tcpi_unacked
//	28  u32 tcpi_sacked
//	32  u32 tcpi_lost
//	36  u32 tcpi_retrans
//	40  u32 tcpi_fackets
//	44  u32 tcpi_last_data_sent
//	48  u32 tcpi_last_ack_sent
//	52  u32 tcpi_last_data_recv
//	56  u32 tcpi_last_ack_recv
//	60  u32 tcpi_pmtu
//	64  u32 tcpi_rcv_ssthresh
//	68  u32 tcpi_rtt            <- smoothed RTT, microseconds
//	72  u32 tcpi_rttvar
//	76  u32 tcpi_snd_ssthresh
//	80  u32 tcpi_snd_cwnd
//	84  u32 tcpi_advmss
//	88  u32 tcpi_reordering
//	92  u32 tcpi_rcv_rtt
//	96  u32 tcpi_rcv_space
//	100 u32 tcpi_total_retrans  <- retransmissions of the whole connection
//	104 u64 tcpi_pacing_rate    (first 8-byte member)
//
// Both fields we need sit in the fixed prefix that predates every later
// addition, and every member in front of them is a u8 or a naturally aligned
// u32, so the offsets are the same on amd64 and arm64 (and on ILP32 as well).
// The buffer is parsed by offset rather than through a Go struct, so no
// compiler padding can shift them.
const (
	tcpInfoRTTOffset       = 68
	tcpInfoTotalRetrOffset = 100
	tcpInfoMinLen          = tcpInfoTotalRetrOffset + 4
)

// tcpInfo reads TCP_INFO from the socket behind conn.
//
// ok is false when the kernel view is unavailable: a platform without
// TCP_INFO, a descriptor we cannot ask, or a kernel that returns a struct
// shorter than the fields we need. rttUs is the smoothed RTT in microseconds
// and is 0 while the connection has no RTT sample yet.
func tcpInfo(conn net.Conn) (rttUs uint32, retrans uint32, ok bool) {
	rc, isSocket := rawConn(conn)
	if !isSocket {
		return 0, 0, false
	}
	var (
		rtt, retr uint32
		got       bool
	)
	err := rc.Control(func(fd uintptr) {
		buf := make([]byte, 256)
		optlen := uint32(len(buf))
		_, _, errno := syscall.Syscall6(
			syscall.SYS_GETSOCKOPT,
			fd,
			uintptr(syscall.IPPROTO_TCP),
			uintptr(tcpInfoOpt),
			uintptr(unsafe.Pointer(&buf[0])),
			uintptr(unsafe.Pointer(&optlen)),
			0,
		)
		if errno != 0 || int(optlen) < tcpInfoMinLen {
			return
		}
		rtt = binary.NativeEndian.Uint32(buf[tcpInfoRTTOffset:])
		retr = binary.NativeEndian.Uint32(buf[tcpInfoTotalRetrOffset:])
		got = true
	})
	if err != nil || !got {
		return 0, 0, false
	}
	return rtt, retr, true
}

// rawConn unwraps the layers a probe connection may carry (a TLS session to an
// https proxy, for instance) until it reaches the raw socket.
func rawConn(conn net.Conn) (syscall.RawConn, bool) {
	for i := 0; i < 8; i++ {
		if sc, ok := conn.(syscall.Conn); ok {
			rc, err := sc.SyscallConn()
			if err != nil || rc == nil {
				return nil, false
			}
			return rc, true
		}
		nc, ok := conn.(interface{ NetConn() net.Conn })
		if !ok {
			return nil, false
		}
		next := nc.NetConn()
		if next == nil || next == conn {
			return nil, false
		}
		conn = next
	}
	return nil, false
}
