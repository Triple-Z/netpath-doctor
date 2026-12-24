//go:build !linux

package probe

import "net"

// tcpInfo is a no-op off Linux.
//
// Reading a per-socket RTT and retransmission counter needs a getsockopt call
// with a raw struct that the Go standard library only exposes on Linux. macOS
// has TCP_CONNECTION_INFO, but its layout is not covered by a stable,
// documented struct in the standard library, so guessing at it would risk
// printing a number that means something else. The probe therefore reports no
// kernel numbers here and every downstream field is simply omitted.
func tcpInfo(net.Conn) (rttUs uint32, retrans uint32, ok bool) { return 0, 0, false }
