//go:build linux

package platform

import (
	"syscall"
	"unsafe"
)

// soCookie is SO_COOKIE from <asm-generic/socket.h>.
const soCookie = 57

// SocketCookie returns the kernel's identifier of a socket, which the eBPF
// helper reports as well. It is 0 when the kernel cannot answer.
func SocketCookie(fd uintptr) uint64 {
	var cookie uint64
	n := uint32(unsafe.Sizeof(cookie))
	_, _, errno := syscall.Syscall6(syscall.SYS_GETSOCKOPT, fd, syscall.SOL_SOCKET, soCookie,
		uintptr(unsafe.Pointer(&cookie)), uintptr(unsafe.Pointer(&n)), 0)
	if errno != 0 {
		return 0
	}
	return cookie
}
