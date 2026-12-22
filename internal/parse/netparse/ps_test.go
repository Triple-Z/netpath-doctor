package netparse

import (
	"strings"
	"testing"

	"github.com/Triple-Z/netpath-doctor/internal/model"
)

// realPSOutput is the shape of `ps -Ao pid,ppid,user,comm,args` on macOS;
// identifying values are fictional.
const realPSOutput = `  PID  PPID USER               COMM               ARGS
  301     1 root               /Library/Privile   /Library/PrivilegedHelperTools/party.mihomo.helper
  302     1 root               /Library/Privile   /Library/PrivilegedHelperTools/io.github.clash-verge-rev.clash-verge-rev.service.bundle/Contents/MacOS/clash-verge-service
  303     1 devuser            /Applications/Cl   /Applications/Clash Verge.app/Contents/MacOS/clash-verge
 1004   302 root               /Library/Applica   /Library/Application Support/clash-verge-service/cores/verge-mihomo -d /Library/Application Support/clash-verge-service/users/501/runtime -f /Library/Application Support/clash-verge-service/users/501/runtime/config.yaml -ext-ctl-unix /var/run/clash-verge-service/users/501/verge-mihomo.sock
20003     1 devuser            /Applications/Ta   /Applications/Tailscale.app/Contents/MacOS/Tailscale
20004     1 root               /Library/SystemE   /Library/SystemExtensions/00000000-1111-2222-3333-444444444444/io.tailscale.ipn.macsys.network-extension.systemextension/Contents/MacOS/io.tailscale.ipn.macsys.network-extension
20006     1 devuser            /Applications/Sh   /Applications/Shadowrocket.app/Contents/PlugIns/WidgetExtension.appex/Contents/MacOS/WidgetExtension
 304     1 devuser            ControlCe          /System/Library/CoreServices/ControlCenter.app/Contents/MacOS/ControlCenter
20005     1 devuser            opencode           opencode serve
`

func TestParsePS(t *testing.T) {
	agents := ParsePS(realPSOutput)
	if len(agents) == 0 {
		t.Fatal("ParsePS found no agents")
	}
	byPID := map[int]model.Agent{}
	for _, a := range agents {
		byPID[a.PID] = a
	}
	if a, ok := byPID[1004]; !ok {
		t.Fatal("verge-mihomo core (pid 1004) must be recognised")
	} else if a.Kind != "mihomo" {
		t.Fatalf("pid 1004 kind = %q, want mihomo", a.Kind)
	}
	if a, ok := byPID[20003]; !ok || a.Kind != "tailscale" {
		t.Fatalf("Tailscale.app must be recognised as tailscale, got %+v", a)
	}
	if a, ok := byPID[20004]; !ok || a.Kind != "tailscale" {
		t.Fatalf("Tailscale network extension must be recognised, got %+v", a)
	}
	if a, ok := byPID[20006]; !ok || a.Kind != "shadowrocket" {
		t.Fatalf("Shadowrocket widget must be recognised, got %+v", a)
	}
	if _, ok := byPID[304]; ok {
		t.Fatal("ControlCenter must not be treated as a network agent")
	}
	if _, ok := byPID[20005]; ok {
		t.Fatal("opencode must not be treated as a network agent")
	}
}

func TestParsePSIgnoresHeaderAndJunk(t *testing.T) {
	out := "PID PPID USER COMM ARGS\nnot-a-pid x y z\n\n"
	if got := ParsePS(out); len(got) != 0 {
		t.Fatalf("ParsePS = %v, want empty", got)
	}
}

func TestAgentKindFor(t *testing.T) {
	tests := []struct {
		args     string
		wantKind string
	}{
		{"/usr/local/bin/mihomo -d /etc/mihomo", "mihomo"},
		{"/opt/clash/clash -d /etc/clash", "clash"},
		{"/Applications/Surge.app/Contents/MacOS/Surge", "surge"},
		{"/usr/bin/sing-box run", "sing-box"},
		{"/usr/sbin/tailscaled", "tailscale"},
		{"/usr/bin/wg-quick up wg0", "wireguard"},
		{"/usr/sbin/openvpn --config x.ovpn", "openvpn"},
		{"/usr/bin/python3 -m http.server", ""},
		{"", ""},
	}
	for _, tc := range tests {
		kind, name, match := AgentKindFor(tc.args)
		if kind != tc.wantKind {
			t.Errorf("AgentKindFor(%q) kind = %q, want %q", tc.args, kind, tc.wantKind)
		}
		if tc.wantKind != "" && (name == "" || match == "") {
			t.Errorf("AgentKindFor(%q) must return a name and the matched pattern", tc.args)
		}
	}
}

func TestParsePSAllAndMatchProcs(t *testing.T) {
	entries := ParsePSAll(realPSOutput)
	if len(entries) < 8 {
		t.Fatalf("ParsePSAll returned %d entries, want >= 8", len(entries))
	}
	pids := MatchProcs(entries, "verge-mihomo")
	if len(pids) != 1 || pids[0] != 1004 {
		t.Fatalf("MatchProcs(verge-mihomo) = %v, want [1004]", pids)
	}
	if got := MatchProcs(entries, "Tailscale"); len(got) != 2 {
		t.Fatalf("MatchProcs(Tailscale) = %v, want 2 pids", got)
	}
	if got := MatchProcs(entries, "definitely-not-running"); len(got) != 0 {
		t.Fatalf("MatchProcs must return nothing for an unknown name, got %v", got)
	}
	if got := MatchProcs(entries, ""); len(got) != 0 {
		t.Fatalf("MatchProcs must reject an empty name, got %v", got)
	}
	if got := MatchProcs(entries, "  OPENCODE "); len(got) != 1 || got[0] != 20005 {
		t.Fatalf("MatchProcs must be case-insensitive and trimmed, got %v", got)
	}
}

// realLsofOutput has the shape of `lsof -Pan -p 20005 -i`; values are fictional.
const realLsofOutput = `COMMAND    PID    USER   FD   TYPE             DEVICE SIZE/OFF NODE NAME
opencode 20005 devuser    6u  IPv4 0x1111111111111111      0t0  TCP 127.0.0.1:50001 (LISTEN)
opencode 20005 devuser   10u  IPv4 0x2222222222222222      0t0  TCP 198.18.0.1:50002->198.18.1.63:443 (ESTABLISHED)
`

func TestParseLsofSockets(t *testing.T) {
	socks := ParseLsofSockets(realLsofOutput)
	if len(socks) != 2 {
		t.Fatalf("ParseLsofSockets returned %d sockets, want 2", len(socks))
	}
	byState := map[string]model.Socket{}
	for _, s := range socks {
		byState[s.State] = s
	}
	l, ok := byState["LISTEN"]
	if !ok {
		t.Fatalf("no LISTEN socket parsed: %+v", socks)
	}
	if l.Command != "opencode" || l.PID != 20005 || l.User != "devuser" || l.FD != "6u" {
		t.Fatalf("LISTEN socket metadata wrong: %+v", l)
	}
	if l.Proto != "TCP" || l.Family != "IPv4" {
		t.Fatalf("LISTEN socket proto/family wrong: %+v", l)
	}
	if l.LocalAddr != "127.0.0.1" || l.LocalPort != 50001 {
		t.Fatalf("LISTEN local addr wrong: %+v", l)
	}
	if l.RemoteAddr != "" || l.RemotePort != 0 {
		t.Fatalf("LISTEN socket must have no remote: %+v", l)
	}

	e, ok := byState["ESTABLISHED"]
	if !ok {
		t.Fatalf("no ESTABLISHED socket parsed: %+v", socks)
	}
	if e.LocalAddr != "198.18.0.1" || e.LocalPort != 50002 {
		t.Fatalf("ESTABLISHED local wrong: %+v", e)
	}
	if e.RemoteAddr != "198.18.1.63" || e.RemotePort != 443 {
		t.Fatalf("ESTABLISHED remote wrong: %+v", e)
	}
}

func TestParseLsofSocketsIPv6AndWildcard(t *testing.T) {
	out := `COMMAND     PID    USER   FD   TYPE             DEVICE SIZE/OFF NODE NAME
nodeapp   20007 devuser  108u  IPv4 0x3333333333333333      0t0  TCP *:8080 (LISTEN)
syncapp   20008 devuser   33u  IPv6 0x4444444444444444      0t0  TCP [fd7a:115c:a1e0::abc:1234]:50004 (LISTEN)
nodeapp   20007 devuser   97u  IPv4 0x5555555555555555      0t0  TCP 100.64.10.20:50003->100.64.10.200:22 (ESTABLISHED)
`
	socks := ParseLsofSockets(out)
	if len(socks) != 3 {
		t.Fatalf("got %d sockets, want 3", len(socks))
	}
	if socks[0].LocalAddr != "*" || socks[0].LocalPort != 8080 {
		t.Fatalf("wildcard listener wrong: %+v", socks[0])
	}
	if socks[1].LocalAddr != "fd7a:115c:a1e0::abc:1234" || socks[1].LocalPort != 50004 {
		t.Fatalf("IPv6 listener wrong: %+v", socks[1])
	}
	if socks[2].RemoteAddr != "100.64.10.200" || socks[2].RemotePort != 22 {
		t.Fatalf("IPv4 established wrong: %+v", socks[2])
	}
}

func TestParseLsofSocketsIgnoresJunk(t *testing.T) {
	out := "COMMAND PID USER FD TYPE DEVICE SIZE/OFF NODE NAME\nbroken line\n"
	if got := ParseLsofSockets(out); len(got) != 0 {
		t.Fatalf("ParseLsofSockets = %v, want empty", got)
	}
}

func TestParseLsofListeners(t *testing.T) {
	ls := ParseLsofListeners(realLsofOutput)
	if len(ls) != 1 {
		t.Fatalf("ParseLsofListeners returned %d, want 1", len(ls))
	}
	if ls[0].Port != 50001 || ls[0].PID != 20005 || ls[0].Proto != "TCP" {
		t.Fatalf("listener wrong: %+v", ls[0])
	}
}

func TestFilterSocketsByPID(t *testing.T) {
	socks := ParseLsofSockets(realLsofOutput)
	if got := FilterSocketsByPID(socks, 20005); len(got) != 2 {
		t.Fatalf("FilterSocketsByPID = %d, want 2", len(got))
	}
	if got := FilterSocketsByPID(socks, 1); len(got) != 0 {
		t.Fatalf("FilterSocketsByPID for a foreign pid = %d, want 0", len(got))
	}
}

// TestLsofScopedToPID covers the macOS behaviour where a non-root `lsof -p
// <root-pid>` silently dumps every visible socket instead of failing.
func TestLsofScopedToPID(t *testing.T) {
	socks := ParseLsofSockets(realLsofOutput)
	if !LsofScopedToPID(socks, 20005) {
		t.Fatal("output containing the requested pid must count as scoped")
	}
	if LsofScopedToPID(socks, 1004) {
		t.Fatal("output without the requested pid must NOT count as scoped")
	}
	if !LsofScopedToPID(nil, 1004) {
		t.Fatal("empty output must be treated as scoped (nothing to misreport)")
	}
}

func TestSplitHostPortLoose(t *testing.T) {
	tests := []struct {
		in       string
		wantHost string
		wantPort int
	}{
		{"198.18.0.152:443", "198.18.0.152", 443},
		{"[fd7a:115c:a1e0::1]:22", "fd7a:115c:a1e0::1", 22},
		{"*:7000", "*", 7000},
		{"no-port", "no-port", 0},
		{"", "", 0},
		{"host:notaport", "host:notaport", 0},
	}
	for _, tc := range tests {
		h, p := splitHostPortLoose(tc.in)
		if h != tc.wantHost || p != tc.wantPort {
			t.Errorf("splitHostPortLoose(%q) = (%q,%d), want (%q,%d)", tc.in, h, p, tc.wantHost, tc.wantPort)
		}
	}
}

func TestSplitLsofName(t *testing.T) {
	l, r := splitLsofName("198.18.0.1:50002->198.18.1.63:443")
	if l != "198.18.0.1:50002" || r != "198.18.1.63:443" {
		t.Fatalf("splitLsofName = (%q,%q)", l, r)
	}
	l, r = splitLsofName("127.0.0.1:50001")
	if l != "127.0.0.1:50001" || r != "" {
		t.Fatalf("splitLsofName = (%q,%q)", l, r)
	}
}

func TestParsePSHandlesCRLF(t *testing.T) {
	out := strings.ReplaceAll(realPSOutput, "\n", "\r\n")
	agents := ParsePS(out)
	if len(agents) == 0 {
		t.Fatal("CRLF output must still parse")
	}
	for _, a := range agents {
		if strings.ContainsRune(a.Args, '\r') {
			t.Fatalf("trailing CR leaked into args: %q", a.Args)
		}
	}
}
