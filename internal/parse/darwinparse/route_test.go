package darwinparse

import (
	"testing"
)

// realRouteGetTun is `route -n get 1.1.1.1` on a host where a mihomo fake-IP
// TUN owns the aggregate routes.
const realRouteGetTun = `   route to: 1.1.1.1
destination: 1.0.0.0
       mask: 255.0.0.0
    gateway: 198.18.0.1
  interface: utun1024
      flags: <UP,GATEWAY,DONE,STATIC,PRCLONING>
 recvpipe  sendpipe  ssthresh  rtt,msec    rttvar  hopcount      mtu     expire
       0         0         0         0         0         0      1500         0
`

// realRouteGetOnLink has no gateway line at all.
const realRouteGetOnLink = `   route to: 100.100.100.100
destination: 100.100.100.100
       mask: 255.255.255.255
  interface: utun8
      flags: <UP,DONE,CLONING,STATIC>
 recvpipe  sendpipe  ssthresh  rtt,msec    rttvar  hopcount      mtu     expire
       0         0         0         0         0         0      1280         0
`

const realRouteGetLAN = `   route to: 192.168.1.1
destination: 192.168.1.1
  interface: en0
      flags: <UP,HOST,DONE,LLINFO,WASCLONED,IFSCOPE,IFREF,ROUTER>
 recvpipe  sendpipe  ssthresh  rtt,msec    rttvar  hopcount      mtu     expire
       0         0         0         0         0         0      1500      1199
`

func TestParseRouteGetTun(t *testing.T) {
	r := ParseRouteGet(realRouteGetTun, "1.1.1.1")
	if r.Queried != "1.1.1.1" {
		t.Fatalf("Queried = %q", r.Queried)
	}
	if r.Mask != "255.0.0.0" {
		t.Fatalf("Mask = %q", r.Mask)
	}
	if r.Gateway != "198.18.0.1" {
		t.Fatalf("Gateway = %q", r.Gateway)
	}
	if r.Interface != "utun1024" {
		t.Fatalf("Interface = %q", r.Interface)
	}
	if r.MTU != 1500 {
		t.Fatalf("MTU = %d, want 1500", r.MTU)
	}
	want := []string{"UP", "GATEWAY", "DONE", "STATIC", "PRCLONING"}
	if len(r.Flags) != len(want) {
		t.Fatalf("Flags = %v, want %v", r.Flags, want)
	}
	for i := range want {
		if r.Flags[i] != want[i] {
			t.Fatalf("Flags = %v, want %v", r.Flags, want)
		}
	}
	if r.Source != "route -n get" {
		t.Fatalf("Source = %q", r.Source)
	}
}

func TestParseRouteGetOnLink(t *testing.T) {
	r := ParseRouteGet(realRouteGetOnLink, "100.100.100.100")
	if r.Gateway != "" {
		t.Fatalf("on-link route must have no gateway, got %q", r.Gateway)
	}
	if r.Interface != "utun8" {
		t.Fatalf("Interface = %q", r.Interface)
	}
	if r.MTU != 1280 {
		t.Fatalf("MTU = %d, want 1280", r.MTU)
	}
}

func TestParseRouteGetLAN(t *testing.T) {
	r := ParseRouteGet(realRouteGetLAN, "192.168.1.1")
	if r.Interface != "en0" {
		t.Fatalf("Interface = %q", r.Interface)
	}
	if r.Mask != "" {
		t.Fatalf("Mask should be absent, got %q", r.Mask)
	}
	if r.MTU != 1500 {
		t.Fatalf("MTU = %d", r.MTU)
	}
	if len(r.Flags) != 8 {
		t.Fatalf("Flags = %v", r.Flags)
	}
}

func TestParseRouteGetDefault(t *testing.T) {
	out := `   route to: default
destination: default
       mask: default
    gateway: 192.168.1.1
  interface: en0
      flags: <UP,GATEWAY,DONE,STATIC,PRCLONING,GLOBAL>
 recvpipe  sendpipe  ssthresh  rtt,msec    rttvar  hopcount      mtu     expire
       0         0         0         0         0         0      1500         0
`
	r := ParseRouteGet(out, "")
	if r.Queried != "default" {
		t.Fatalf("Queried = %q, want the route-to value to fill in", r.Queried)
	}
	if r.Mask != "default" {
		t.Fatalf("Mask = %q", r.Mask)
	}
	if r.Interface != "en0" {
		t.Fatalf("Interface = %q", r.Interface)
	}
}

func TestParseRouteGetEmpty(t *testing.T) {
	r := ParseRouteGet("", "1.1.1.1")
	if r.Interface != "" || r.MTU != 0 || len(r.Flags) != 0 {
		t.Fatalf("empty input must yield an empty route, got %+v", r)
	}
	if r.Queried != "1.1.1.1" {
		t.Fatalf("Queried must be preserved, got %q", r.Queried)
	}
}

func TestIsAllDigitsAndSpaces(t *testing.T) {
	for _, s := range []string{"0 0 0 0 0 0 1500 0", "  12  "} {
		if !isAllDigitsAndSpaces(s) {
			t.Errorf("%q should be all digits", s)
		}
	}
	for _, s := range []string{"", "recvpipe mtu", "0 0 x"} {
		if isAllDigitsAndSpaces(s) {
			t.Errorf("%q should not be all digits", s)
		}
	}
}

func TestParseFlags(t *testing.T) {
	got := parseFlags("<UP,GATEWAY, DONE>")
	want := []string{"UP", "GATEWAY", "DONE"}
	if len(got) != len(want) {
		t.Fatalf("parseFlags = %v, want %v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("parseFlags = %v, want %v", got, want)
		}
	}
	if got := parseFlags("no brackets"); len(got) != 1 || got[0] != "no brackets" {
		t.Fatalf("parseFlags without brackets = %v", got)
	}
}

// realNetstatRoutes has the shape of `netstat -rn -f inet`; values are fictional.
const realNetstatRoutes = `Routing tables

Internet:
Destination        Gateway            Flags               Netif Expire
default            192.168.1.1        UGScg                 en0
default            link#27            UCSIg               utun8
1                  198.18.0.1         UGSc             utun1024
2/7                198.18.0.1         UGSc             utun1024
4/6                198.18.0.1         UGSc             utun1024
100.64/10          link#27            UCS                 utun8
100.64.10.20       100.64.10.20       UH                  utun8
127                127.0.0.1          UCS                   lo0
127.0.0.1          127.0.0.1          UH                    lo0
169.254            link#12            UCS                   en0      !
192.168.1          link#12            UCS                   en0      !
192.168.1.123/32   link#12            UCS                   en0      !
196.0.0/6          198.18.0.1         UGSc             utun1024
198.18.0.1         198.18.0.1         UH               utun1024
224.0.0/4          link#12            UmCS                  en0      !

Internet6:
Destination                             Gateway                                 Flags               Netif Expire
::1                                     ::1                                     UHL                   lo0
`

func TestParseNetstatRoutes(t *testing.T) {
	rows := ParseNetstatRoutes(realNetstatRoutes)
	if len(rows) != 15 {
		t.Fatalf("got %d rows, want 15 (the Internet6 section must be excluded)", len(rows))
	}
	if rows[0].Destination != "default" || rows[0].Gateway != "192.168.1.1" || rows[0].Netif != "en0" {
		t.Fatalf("first row wrong: %+v", rows[0])
	}
	if rows[2].Destination != "1" || rows[2].Netif != "utun1024" {
		t.Fatalf("third row wrong: %+v", rows[2])
	}
	// The "!" marker in the Expire column must not corrupt the Netif field.
	for _, r := range rows {
		if r.Netif == "!" {
			t.Fatalf("row %+v has a corrupted Netif", r)
		}
	}
	found := false
	for _, r := range rows {
		if r.Destination == "169.254" && r.Expire == "!" {
			found = true
		}
	}
	if !found {
		t.Fatal("the '!' expire marker should be preserved")
	}
}

func TestParseNetstatRoutesEmpty(t *testing.T) {
	if got := ParseNetstatRoutes(""); len(got) != 0 {
		t.Fatalf("ParseNetstatRoutes(\"\") = %v", got)
	}
	if got := ParseNetstatRoutes("Routing tables\n\n"); len(got) != 0 {
		t.Fatalf("header-only input = %v", got)
	}
}
