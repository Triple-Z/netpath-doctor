//go:build !linux

package platform

// SocketCookie has no equivalent outside Linux.
func SocketCookie(uintptr) uint64 { return 0 }
