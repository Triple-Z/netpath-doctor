package netparse

import (
	"net"
	"strconv"
	"strings"
)

// JoinHostPort is net.JoinHostPort with an explicit bracket guard so that a
// host string that already carries brackets does not get double-wrapped.
func JoinHostPort(host string, port int) string {
	host = strings.TrimSpace(host)
	host = strings.TrimPrefix(host, "[")
	host = strings.TrimSuffix(host, "]")
	if strings.Contains(host, ":") {
		return "[" + host + "]:" + strconv.Itoa(port)
	}
	return net.JoinHostPort(host, strconv.Itoa(port))
}
