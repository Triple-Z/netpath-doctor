package linuxparse

import "strings"

// ParseFdinfoIff returns the interface name a TUN/TAP file descriptor is bound
// to, or "" when the file carries no `iff:` line.
//
// Since Linux 3.18 the tun driver adds one line to /proc/<pid>/fdinfo/<fd> for
// every descriptor opened on /dev/net/tun:
//
//	pos:	0
//	flags:	02
//	mnt_id:	15
//	ino:	1234
//	iff:	tun0
//
// An empty result means either that the descriptor is not a TUN device or that
// the device has already been detached (the kernel only prints the line while
// the descriptor still owns the device).
func ParseFdinfoIff(content string) string {
	for _, raw := range strings.Split(content, "\n") {
		line := strings.TrimSpace(strings.TrimRight(raw, "\r"))
		rest, ok := strings.CutPrefix(line, "iff:")
		if !ok {
			continue
		}
		return strings.TrimSpace(rest)
	}
	return ""
}
