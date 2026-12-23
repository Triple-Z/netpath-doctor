package redact_test

import (
	"bytes"
	"encoding/json"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/Triple-Z/netpath-doctor/internal/cli"
	"github.com/Triple-Z/netpath-doctor/internal/diagnose"
	"github.com/Triple-Z/netpath-doctor/internal/model"
	"github.com/Triple-Z/netpath-doctor/internal/redact"
	"github.com/Triple-Z/netpath-doctor/internal/render"
)

// --------------------------------------------------------------- layer 1

func TestScrubTextCredentials(t *testing.T) {
	tests := []struct {
		name string
		in   string
		want string
	}{
		{
			name: "user and password",
			in:   "http://user:pass@127.0.0.1:7890",
			want: "http://***:***@127.0.0.1:7890",
		},
		{
			name: "user only",
			in:   "https://alice@proxy.internal:8443",
			want: "https://***@proxy.internal:8443",
		},
		{
			name: "socks proxy",
			in:   "socks5://bob:pass@10.0.0.9:1080",
			want: "socks5://***:***@10.0.0.9:1080",
		},
		{
			name: "no credentials",
			in:   "http://127.0.0.1:7890",
			want: "http://127.0.0.1:7890",
		},
		{
			name: "sensitive query params",
			in:   "https://api.example.com/v1?access_token=abc123&page=2",
			want: "https://api.example.com/v1?access_token=***&page=2",
		},
		{
			name: "query key is case insensitive",
			in:   "https://api.example.com/v1?API_KEY=abc123&Token=zzz&Signature=s1",
			want: "https://api.example.com/v1?API_KEY=***&Token=***&Signature=***",
		},
		{
			name: "compound key",
			in:   "https://h/p?refresh_token=abc&client_secret=def&keyword=keep",
			want: "https://h/p?refresh_token=***&client_secret=***&keyword=keep",
		},
		{
			name: "fragment preserved",
			in:   "https://h/p?token=abc#frag",
			want: "https://h/p?token=***#frag",
		},
		{
			name: "url inside a sentence",
			in:   `HTTP_PROXY="http://user:pass@127.0.0.1:7890" 已设置`,
			want: `HTTP_PROXY="http://***:***@127.0.0.1:7890" 已设置`,
		},
		{
			name: "at sign in path is not userinfo",
			in:   "https://example.com/a@b",
			want: "https://example.com/a@b",
		},
		{
			name: "plain text untouched",
			in:   "no url here at all",
			want: "no url here at all",
		},
		{
			name: "empty",
			in:   "",
			want: "",
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got := redact.ScrubText(tc.in); got != tc.want {
				t.Fatalf("ScrubText(%q)\n got %q\nwant %q", tc.in, got, tc.want)
			}
		})
	}
}

func TestScrubArgsCredentials(t *testing.T) {
	tests := []struct {
		name string
		in   string
		want string
	}{
		{
			name: "space separated flag value",
			in:   "mihomo -f config.yaml --token abc123 --secret s3cr3t",
			want: "mihomo -f config.yaml --token *** --secret ***",
		},
		{
			name: "equals form",
			in:   "sing-box --password=hunter2 --config /etc/sb.json",
			want: "sing-box --password=*** --config /etc/sb.json",
		},
		{
			name: "short k flag",
			in:   "tool -k mykey --other value",
			want: "tool -k *** --other value",
		},
		{
			name: "credential url in args",
			in:   "curl https://user:pass@example.com/x",
			want: "curl https://***:***@example.com/x",
		},
		{
			name: "flag without value",
			in:   "tool --token --verbose",
			want: "tool --token --verbose",
		},
		{
			name: "nothing sensitive",
			in:   "tailscaled --socket=/var/run/tailscale/tailscaled.sock",
			want: "tailscaled --socket=/var/run/tailscale/tailscaled.sock",
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got := redact.ScrubArgs(tc.in); got != tc.want {
				t.Fatalf("ScrubArgs(%q)\n got %q\nwant %q", tc.in, got, tc.want)
			}
		})
	}
}

func TestScrubCredentialsCoversReportFields(t *testing.T) {
	rep := credentialReport()
	redact.ScrubCredentials(rep)

	checks := map[string]string{
		"target.raw":       rep.Target.Raw,
		"env.http_proxy":   rep.Env.HTTPProxy,
		"env.https_proxy":  rep.Env.HTTPSProxy,
		"env.all_proxy":    rep.Env.AllProxy,
		"sysproxy.pac":     rep.SysProxy.PACURL,
		"tcp.via_proxy":    rep.Probes.TCP[0].ViaProxy,
		"http.via_proxy":   rep.Probes.HTTP[0].ViaProxy,
		"finding.detail":   rep.Findings[0].Detail,
		"finding.action":   rep.Findings[0].Action,
		"verdict":          rep.Verdict,
		"agent.args":       rep.Agents[0].Args,
		"dns.hijack":       rep.DNS.HijackReason,
		"listener.command": rep.Listeners[0].Command,
	}
	for field, got := range checks {
		if strings.Contains(got, "s3cr3t") || strings.Contains(got, "hunter2") || strings.Contains(got, "tok-abc") {
			t.Errorf("%s still leaks a credential: %q", field, got)
		}
	}
	if !strings.Contains(rep.Env.HTTPSProxy, "***:***@") {
		t.Errorf("https proxy userinfo not masked: %q", rep.Env.HTTPSProxy)
	}
	if !strings.Contains(rep.SysProxy.PACURL, "token=***") {
		t.Errorf("PAC query token not masked: %q", rep.SysProxy.PACURL)
	}
	if !strings.Contains(rep.Agents[0].Args, "--token ***") {
		t.Errorf("agent flag value not masked: %q", rep.Agents[0].Args)
	}
}

func TestScrubCredentialsKeepsAddressesAndIdentity(t *testing.T) {
	rep := credentialReport()
	redact.ScrubCredentials(rep)

	if rep.DNS.SystemIPs[0] != "198.18.0.152" {
		t.Errorf("layer 1 must not touch addresses, got %q", rep.DNS.SystemIPs[0])
	}
	if rep.Agents[0].User != "devuser" {
		t.Errorf("layer 1 must not touch usernames, got %q", rep.Agents[0].User)
	}
	if !strings.Contains(rep.Agents[0].Args, "/Users/devuser/") {
		t.Errorf("layer 1 must not touch paths, got %q", rep.Agents[0].Args)
	}
}

// --------------------------------------------------------------- layer 2

func TestRedactForSharePreservesDiagnosticAddresses(t *testing.T) {
	keep := []string{
		"127.0.0.1", "127.9.9.9", "::1", // loopback
		"0.0.0.0", "::", // unspecified
		"198.18.0.152", "198.19.255.254", "240.1.2.3", // fake-IP v4
		"fc00::1", "fdfe:dcba:9876::1", // fake-IP v6
		"1.1.1.1", "1.0.0.1", "8.8.8.8", "8.8.4.4", "9.9.9.9",
		"114.114.114.114", "223.5.5.5", "119.29.29.29", // public resolvers
	}
	for _, s := range keep {
		if got := redact.ShareText(s); got != s {
			t.Errorf("ShareText(%q) = %q, want it preserved", s, got)
		}
	}
}

func TestRedactForShareAddressBuckets(t *testing.T) {
	r := redact.New(true)
	inputs := []string{
		"10.1.2.3", "172.20.0.5", "192.168.1.1", // RFC 1918
		"100.101.102.103", "fd7a:115c:a1e0::5", // CGNAT / Tailscale
		"104.16.1.1", "203.0.113.9", "2606:4700::1111", // public
	}
	for _, in := range inputs {
		r.AddText(in)
	}
	r.Prepare()

	wantPrefix := map[string]string{
		"10.1.2.3":          "<lan-ip#",
		"172.20.0.5":        "<lan-ip#",
		"192.168.1.1":       "<lan-ip#",
		"100.101.102.103":   "<cgnat-ip#",
		"fd7a:115c:a1e0::5": "<cgnat-ip#",
		"104.16.1.1":        "<pub-ip#",
		"203.0.113.9":       "<pub-ip#",
		"2606:4700::1111":   "<pub-ip#",
	}
	seen := map[string]string{}
	for _, in := range inputs {
		got := r.Text(in)
		if !strings.HasPrefix(got, wantPrefix[in]) || !strings.HasSuffix(got, ">") {
			t.Errorf("Text(%q) = %q, want a %s…> token", in, got, wantPrefix[in])
			continue
		}
		if prev, ok := seen[got]; ok && prev != in {
			t.Errorf("two different addresses collapsed onto %q: %q and %q", got, prev, in)
		}
		seen[got] = in
	}
	if len(seen) != len(inputs) {
		t.Errorf("expected %d distinct tokens, got %d: %v", len(inputs), len(seen), seen)
	}

	// The same address must always get the same token.
	if again := r.Text("192.168.1.1:8080"); again != r.Text("192.168.1.1")+":8080" {
		t.Errorf("port suffix handling broke consistency: %q", again)
	}
}

func TestRedactForShareExactNumbering(t *testing.T) {
	r := redact.New(true)
	for _, s := range []string{"10.0.0.2", "10.0.0.1", "104.16.1.1", "192.168.1.1"} {
		r.AddText(s)
	}
	r.Prepare()

	want := map[string]string{
		"10.0.0.1":    "<lan-ip#1>",
		"10.0.0.2":    "<lan-ip#2>",
		"192.168.1.1": "<lan-ip#3>",
		"104.16.1.1":  "<pub-ip#1>",
	}
	for in, exp := range want {
		if got := r.Text(in); got != exp {
			t.Errorf("Text(%q) = %q, want %q", in, got, exp)
		}
	}
}

func TestRedactForShareTextFormats(t *testing.T) {
	tests := []struct {
		name string
		in   string
		want string
	}{
		{name: "port suffix kept", in: "192.168.1.1:8080", want: "<lan-ip#1>:8080"},
		{name: "cidr suffix kept", in: "192.168.1.1/24", want: "<lan-ip#1>/24"},
		{name: "bracketed v6 with port", in: "[2606:4700::1111]:443", want: "[<pub-ip#1>]:443"},
		{name: "mac colon", in: "00:11:22:33:44:55", want: "<redacted-mac>"},
		{name: "mac cisco", in: "aabb.ccdd.eeff", want: "<redacted-mac>"},
		{name: "mac dashed", in: "00-11-22-33-44-55", want: "<redacted-mac>"},
		{name: "mac with prefix word", in: "MAC:00:11:22:33:44:55", want: "MAC:<redacted-mac>"},
		{name: "ipv6 with 2-hex groups is not a mac", in: "aa:bb:cc:dd:ee:ff:00:11", want: "<pub-ip#1>"},
		{name: "version string untouched", in: "v1.2.3", want: "v1.2.3"},
		{name: "plain word untouched", in: "deadbeef", want: "deadbeef"},
		{name: "timestamp untouched", in: "12:34:56", want: "12:34:56"},
		{name: "home directory", in: "/Users/devuser/.config/clash.yaml", want: "~/.config/clash.yaml"},
		{name: "linux home directory", in: "/home/ubuntu/x", want: "~/x"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got := redact.ShareText(tc.in); got != tc.want {
				t.Fatalf("ShareText(%q)\n got %q\nwant %q", tc.in, got, tc.want)
			}
		})
	}
}

func TestRedactForShareIsConsistentAcrossFields(t *testing.T) {
	rep := shareReport()
	redact.RedactForShare(rep)

	// The same original address must map to the same token everywhere.
	for _, s := range []string{
		rep.DNS.SystemIPs[0],
		rep.DNS.Sources[0].IPs[0],
		rep.Routes[0].Queried,
		rep.Routes[0].Destination,
		rep.Routes[0].Gateway,
		rep.Probes.TCP[0].RemoteAddr,
		rep.Probes.TCP[0].RemoteIP,
		rep.Interfaces[0].IPv4[0],
		rep.DNS.HijackReason,
	} {
		if strings.Contains(s, "192.168.1.1") || strings.Contains(s, "104.16.1.1") {
			t.Errorf("raw address survived in %q", s)
		}
	}
	if rep.Routes[0].Queried != rep.DNS.SystemIPs[0] {
		t.Errorf("route.queried %q != dns.system_ips %q", rep.Routes[0].Queried, rep.DNS.SystemIPs[0])
	}
	if rep.Routes[0].Destination != rep.DNS.SystemIPs[0] {
		t.Errorf("route.destination %q != dns.system_ips %q", rep.Routes[0].Destination, rep.DNS.SystemIPs[0])
	}
	if rep.Probes.TCP[0].RemoteIP != rep.DNS.SystemIPs[0] {
		t.Errorf("tcp.remote_ip %q != dns.system_ips %q", rep.Probes.TCP[0].RemoteIP, rep.DNS.SystemIPs[0])
	}
	if rep.DNS.Sources[0].Server != rep.Routes[0].Gateway {
		t.Errorf("dns source server %q != route gateway %q", rep.DNS.Sources[0].Server, rep.Routes[0].Gateway)
	}
	if !strings.HasPrefix(rep.Routes[0].Gateway, "<lan-ip#") {
		t.Errorf("gateway should be a lan token, got %q", rep.Routes[0].Gateway)
	}
	if !strings.HasPrefix(rep.Process.Sockets[0].RemoteAddr, "<pub-ip#") {
		t.Errorf("public socket peer should be a pub token, got %q", rep.Process.Sockets[0].RemoteAddr)
	}
	if !strings.HasPrefix(rep.Interfaces[0].IPv6[0], "<cgnat-ip#") {
		t.Errorf("tailscale address should be a cgnat token, got %q", rep.Interfaces[0].IPv6[0])
	}
	if rep.DNS.Sources[1].Server != "1.1.1.1" {
		t.Errorf("public resolver must stay readable, got %q", rep.DNS.Sources[1].Server)
	}
	if !strings.Contains(rep.Findings[0].Detail, rep.Routes[0].Gateway) {
		t.Errorf("finding text should reuse the gateway token: %q vs %q", rep.Findings[0].Detail, rep.Routes[0].Gateway)
	}
	if strings.Contains(rep.Findings[0].Detail, "192.168.1.1") {
		t.Errorf("finding text still leaks the gateway: %q", rep.Findings[0].Detail)
	}
}

func TestRedactForShareIdentity(t *testing.T) {
	rep := shareReport()
	redact.RedactForShare(rep)

	if rep.Agents[0].User != "<redacted-user>" {
		t.Errorf("agent user = %q", rep.Agents[0].User)
	}
	if rep.Listeners[0].User != "<redacted-user>" {
		t.Errorf("listener user = %q", rep.Listeners[0].User)
	}
	if rep.Process.Sockets[0].User != "<redacted-user>" {
		t.Errorf("socket user = %q", rep.Process.Sockets[0].User)
	}
	if rep.Agents[0].Args != "mihomo" {
		t.Errorf("agent args should be reduced to the executable basename, got %q", rep.Agents[0].Args)
	}
	if strings.Contains(rep.Agents[0].Path, "/Users/") {
		t.Errorf("home directory survived: %q", rep.Agents[0].Path)
	}
	if !strings.HasPrefix(rep.Agents[0].Path, "~/") {
		t.Errorf("home directory should become ~, got %q", rep.Agents[0].Path)
	}
	if rep.Interfaces[0].Media != "ether <redacted-mac>" {
		t.Errorf("interface media = %q", rep.Interfaces[0].Media)
	}
	if strings.Contains(rep.Verdict, "devuser") {
		t.Errorf("verdict still names the user: %q", rep.Verdict)
	}
}

func TestRedactForShareInternalDomains(t *testing.T) {
	rep := shareReport()
	rep.Env.NoProxy = "localhost,127.0.0.1,.corp.example.com,*.internal.acme.com,github.com,api.anthropic.com"
	rep.DNSConfig = &model.DNSConfig{Resolvers: []model.Resolver{
		{Index: 1, Domain: "corp.example.com", Nameservers: []string{"10.0.0.53"}},
		{Index: 2, Domain: "example.org", Nameservers: []string{"8.8.8.8"}},
	}}
	rep.Target.Host = "api.anthropic.com"
	redact.RedactForShare(rep)

	want := "localhost,127.0.0.1,.<internal-domain#1>,*.<internal-domain#3>,github.com,api.anthropic.com"
	if rep.Env.NoProxy != want {
		t.Fatalf("no_proxy\n got %q\nwant %q", rep.Env.NoProxy, want)
	}
	if rep.DNSConfig.Resolvers[0].Domain != "<internal-domain#1>" {
		t.Errorf("split-DNS domain = %q, want the same token as no_proxy", rep.DNSConfig.Resolvers[0].Domain)
	}
	if rep.DNSConfig.Resolvers[1].Domain != "<internal-domain#2>" {
		t.Errorf("a split-DNS domain is private whatever its spelling, got %q", rep.DNSConfig.Resolvers[1].Domain)
	}
	if rep.DNSConfig.Resolvers[0].Nameservers[0] != "<lan-ip#1>" {
		t.Errorf("private nameserver = %q", rep.DNSConfig.Resolvers[0].Nameservers[0])
	}
}

func TestRedactForShareIsDeterministicAndIdempotent(t *testing.T) {
	a := shareReport()
	b := shareReport()
	redact.RedactForShare(a)
	redact.RedactForShare(b)

	ja, err := json.Marshal(a)
	if err != nil {
		t.Fatal(err)
	}
	jb, err := json.Marshal(b)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(ja, jb) {
		t.Fatalf("redaction is not deterministic:\n%s\n%s", ja, jb)
	}

	// A second pass must not change anything.
	redact.RedactForShare(a)
	ja2, err := json.Marshal(a)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(ja, ja2) {
		t.Fatalf("redaction is not idempotent:\n%s\n%s", ja, ja2)
	}
}

func TestRedactNilReport(t *testing.T) {
	redact.ScrubCredentials(nil)
	redact.RedactForShare(nil)
}

// --------------------------------------------------------------- CLI glue

func TestCLIFlagsRegistered(t *testing.T) {
	var out, errb bytes.Buffer
	if code := cli.Run([]string{"--redact", "--share", "--version"}, &out, &errb); code != 0 {
		t.Fatalf("exit = %d, stderr = %s", code, errb.String())
	}
	if !strings.Contains(out.String(), "netpath-doctor") {
		t.Fatalf("stdout = %q", out.String())
	}
}

func TestCLIApplyRedactionJSONShareMode(t *testing.T) {
	rep := shareReport()
	attr := diagnose.Attribution{
		Owner:      "Clash Verge (mihomo core)",
		Kind:       "fakeip-tun",
		PID:        1004,
		Confidence: "high",
		Basis:      "网卡 utun1024 kind=tun-fakeip；addr=192.168.1.10,192.168.1.1；gateway=192.168.1.1",
	}
	cli.ApplyRedaction(rep, &attr, &cli.Options{Redact: true})

	b, err := render.JSON(rep, attr)
	if err != nil {
		t.Fatalf("render.JSON: %v", err)
	}
	out := unescapeJSON(t, b)

	assertNoLeak(t, "json", out)
	for _, want := range []string{
		"198.18.0.152",        // fake-IP evidence is preserved
		"1.1.1.1",             // public resolvers stay readable
		"<lan-ip#",            // private addresses are tokenised
		"<pub-ip#",            // public addresses are tokenised
		"<redacted-user>",     // account names are gone
		"<redacted-mac>",      // hardware addresses are gone
		"<internal-domain#1>", // intranet suffix is tokenised
		"***",                 // credentials are masked
	} {
		if !strings.Contains(out, want) {
			t.Errorf("json output missing %q\n%s", want, out)
		}
	}
	if !strings.Contains(attr.Basis, "<lan-ip#") {
		t.Errorf("attribution basis not redacted: %q", attr.Basis)
	}
	if strings.Contains(attr.Basis, "192.168.1.1") {
		t.Errorf("attribution basis leaks an address: %q", attr.Basis)
	}
}

func TestCLIApplyRedactionTopologyShareMode(t *testing.T) {
	rep := shareReport()
	attr := diagnose.Attribution{Owner: "Clash", Kind: "fakeip-tun", Basis: "gateway=192.168.1.1"}
	cli.ApplyRedaction(rep, &attr, &cli.Options{Redact: true})

	out := render.Render(rep, attr, render.Options{})
	assertNoLeak(t, "topology", out)
	if !strings.Contains(out, "198.18.0.152") {
		t.Errorf("topology output dropped the fake-IP evidence:\n%s", out)
	}
}

func TestCLIApplyRedactionDefaultModeOnlyScrubsCredentials(t *testing.T) {
	rep := shareReport()
	attr := diagnose.Attribution{Owner: "Clash", Basis: "gateway=192.168.1.1"}
	cli.ApplyRedaction(rep, &attr, &cli.Options{})

	b, err := render.JSON(rep, attr)
	if err != nil {
		t.Fatalf("render.JSON: %v", err)
	}
	out := unescapeJSON(t, b)
	for _, secret := range []string{"s3cr3t", "hunter2", "tok-abc"} {
		if strings.Contains(out, secret) {
			t.Errorf("credential %q survived without --redact:\n%s", secret, out)
		}
	}
	// Without --redact the addresses must stay as they are.
	if !strings.Contains(out, "192.168.1.1") {
		t.Errorf("default mode must not tokenise addresses:\n%s", out)
	}
	if rep.Agents[0].User != "devuser" {
		t.Errorf("default mode must not redact usernames, got %q", rep.Agents[0].User)
	}
}

// unescapeJSON re-encodes the document without HTML escaping so that the
// <…> placeholders can be asserted on directly.
func unescapeJSON(t *testing.T, b []byte) string {
	t.Helper()
	var v any
	if err := json.Unmarshal(b, &v); err != nil {
		t.Fatalf("json.Unmarshal: %v", err)
	}
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(v); err != nil {
		t.Fatalf("json.Encode: %v", err)
	}
	return buf.String()
}

func TestCLIRunRedactEndToEnd(t *testing.T) {
	if testing.Short() {
		t.Skip("runs the real collectors")
	}
	t.Setenv("HTTPS_PROXY", "http://user:pass@127.0.0.1:7890")
	t.Setenv("HTTP_PROXY", "http://user:pass@127.0.0.1:7890")
	t.Setenv("NO_PROXY", "localhost,127.0.0.1,.corp.example.com")

	for _, tc := range []struct {
		name string
		args []string
	}{
		{name: "json", args: []string{"--json", "--redact", "--pid", "999999"}},
		{name: "json share alias", args: []string{"--json", "--share", "--pid", "999999"}},
		{name: "topology", args: []string{"--no-color", "--redact", "--pid", "999999"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var out, errb bytes.Buffer
			if code := cli.Run(tc.args, &out, &errb); code != 0 {
				t.Fatalf("exit = %d, stderr = %s", code, errb.String())
			}
			got := out.String()
			if strings.Contains(got, "pass") {
				t.Errorf("credential leaked:\n%s", got)
			}
			if !strings.Contains(got, "***") {
				t.Errorf("expected masked credentials in the output:\n%s", got)
			}
			for _, re := range []*regexp.Regexp{
				regexp.MustCompile(`\b10\.\d{1,3}\.\d{1,3}\.\d{1,3}\b`),
				regexp.MustCompile(`\b192\.168\.\d{1,3}\.\d{1,3}\b`),
				regexp.MustCompile(`\b172\.(?:1[6-9]|2\d|3[01])\.\d{1,3}\.\d{1,3}\b`),
				regexp.MustCompile(`\b100\.(?:6[4-9]|[7-9]\d|1[01]\d|12[0-7])\.\d{1,3}\.\d{1,3}\b`),
				regexp.MustCompile(`(?i)\b(?:[0-9a-f]{2}:){5}[0-9a-f]{2}\b`),
			} {
				if loc := re.FindString(got); loc != "" {
					t.Errorf("share mode leaked %q:\n%s", loc, got)
				}
			}
			for _, leak := range []string{"/Users/", "/home/", "corp.example.com"} {
				if strings.Contains(got, leak) {
					t.Errorf("share mode leaked %q:\n%s", leak, got)
				}
			}
		})
	}
}

func TestCLIRunDefaultModeStillScrubsCredentials(t *testing.T) {
	if testing.Short() {
		t.Skip("runs the real collectors")
	}
	t.Setenv("HTTPS_PROXY", "http://user:pass@127.0.0.1:7890")

	var out, errb bytes.Buffer
	if code := cli.Run([]string{"--json", "--pid", "999999"}, &out, &errb); code != 0 {
		t.Fatalf("exit = %d, stderr = %s", code, errb.String())
	}
	if strings.Contains(out.String(), "pass") {
		t.Errorf("layer 1 must always scrub credentials:\n%s", out.String())
	}
}

func assertNoLeak(t *testing.T, what, out string) {
	t.Helper()
	leaks := []string{
		"s3cr3t", "hunter2", "tok-abc", // credentials
		"192.168.1.1", "192.168.1.10", "10.0.0.53", // private addresses
		"104.16.1.1", "203.0.113.9", // public addresses
		"100.101.102.103",   // tailscale
		"00:11:22:33:44:55", // hardware address
		"devuser",           // account name
		"/Users/", "/home/", // home directories
		"corp.example.com",        // intranet suffix
		"/Applications/Clash.app", // full command line
		"config.yaml",             // configuration file path
	}
	for _, leak := range leaks {
		if strings.Contains(out, leak) {
			t.Errorf("%s output leaks %q:\n%s", what, leak, out)
		}
	}
}

// ---------------------------------------------------------------- fixtures

func credentialReport() *model.Report {
	return &model.Report{
		Tool:        "netpath-doctor",
		Version:     "0.1.0",
		GeneratedAt: time.Unix(0, 0).UTC(),
		Platform:    "darwin/arm64",
		Mode:        "target",
		Target: model.Target{
			Raw:    "https://user:pass@api.example.com/v1?api_key=tok-abc",
			Host:   "api.example.com",
			Port:   443,
			Scheme: "https",
			Path:   "/v1",
		},
		Env: model.EnvProxy{
			HTTPProxy:  "http://user:s3cr3t@127.0.0.1:7890",
			HTTPSProxy: "http://user:hunter2@127.0.0.1:7890",
			AllProxy:   "socks5://user:s3cr3t@127.0.0.1:1080",
			NoProxy:    "localhost,127.0.0.1",
			SetKeys:    []string{"HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY"},
		},
		SysProxy: &model.SystemProxy{
			PACEnabled: true,
			PACURL:     "http://pac.example.com/proxy.pac?token=tok-abc",
		},
		Agents: []model.Agent{{
			PID:  1004,
			User: "devuser",
			Kind: "mihomo",
			Name: "Clash Verge (mihomo core)",
			Comm: "mihomo",
			Path: "/Applications/Clash.app/Contents/MacOS/mihomo",
			Args: "/Applications/Clash.app/Contents/MacOS/mihomo -f /Users/devuser/.config/clash/config.yaml --token tok-abc",
		}},
		DNS: model.DNSResult{
			Host:         "api.example.com",
			SystemIPs:    []string{"198.18.0.152"},
			Hijacked:     true,
			HijackReason: "系统解析返回 fake-IP，而 https://user:s3cr3t@1.1.1.1/dns-query 返回真实地址",
		},
		Probes: model.ProbeResults{
			TCP: []model.TCPResult{{
				Mode:     "proxy",
				ViaProxy: "http://user:s3cr3t@127.0.0.1:7890",
				OK:       true,
			}},
			HTTP: []model.HTTPResult{{
				Label:    "h1-envproxy",
				Mode:     "proxy",
				ViaProxy: "http://user:hunter2@127.0.0.1:7890",
				OK:       true,
				Status:   200,
			}},
		},
		Listeners: []model.Listener{{
			Command: "clash",
			PID:     1004,
			User:    "devuser",
			Addr:    "127.0.0.1",
			Port:    7890,
		}},
		Findings: []model.Finding{{
			Severity: model.SevInfo,
			Code:     "ENV_PROXY_SET",
			Detail:   `HTTP_PROXY="http://user:s3cr3t@127.0.0.1:7890"`,
			Action:   "把代理换成 https://user:hunter2@127.0.0.1:7890 之前先确认端口",
		}},
		Verdict: "链路可用，代理 http://user:s3cr3t@127.0.0.1:7890 生效",
	}
}

func shareReport() *model.Report {
	return &model.Report{
		Tool:        "netpath-doctor",
		Version:     "0.1.0",
		GeneratedAt: time.Unix(0, 0).UTC(),
		Platform:    "darwin/arm64",
		Mode:        "target",
		Target: model.Target{
			Raw:    "https://api.anthropic.com/v1/messages?api_key=tok-abc",
			Host:   "api.anthropic.com",
			Port:   443,
			Scheme: "https",
			Path:   "/v1/messages",
		},
		Env: model.EnvProxy{
			HTTPSProxy: "http://user:s3cr3t@127.0.0.1:7890",
			NoProxy:    "localhost,127.0.0.1,.corp.example.com",
			SetKeys:    []string{"HTTPS_PROXY"},
		},
		Agents: []model.Agent{{
			PID:  1004,
			User: "devuser",
			Kind: "mihomo",
			Name: "Clash Verge (mihomo core)",
			Comm: "mihomo",
			Path: "/Users/devuser/.config/clash/mihomo",
			Args: "/Applications/Clash.app/Contents/MacOS/mihomo -f /Users/devuser/.config/clash/config.yaml --token tok-abc",
		}},
		Routes: []model.Route{{
			Queried:     "192.168.1.1",
			Destination: "192.168.1.1",
			Mask:        "255.255.255.0",
			Gateway:     "192.168.1.1",
			Interface:   "en0",
			Source:      "192.168.1.10",
		}},
		Interfaces: []model.Interface{{
			Name:  "en0",
			MTU:   1500,
			IPv4:  []string{"192.168.1.10/24"},
			IPv6:  []string{"fd7a:115c:a1e0::1/128"},
			Media: "ether 00:11:22:33:44:55",
			Kind:  "physical",
		}},
		Listeners: []model.Listener{{
			Command: "clash",
			PID:     1004,
			User:    "devuser",
			Addr:    "127.0.0.1",
			Port:    7890,
		}},
		DNS: model.DNSResult{
			Host:         "api.anthropic.com",
			SystemIPs:    []string{"192.168.1.1"},
			ReferenceIPs: []string{"104.16.1.1"},
			ReferenceVia: "doh:cloudflare-dns.com",
			Sources: []model.DNSSource{
				{Name: "system", Kind: "system", Server: "192.168.1.1", IPs: []string{"192.168.1.1"}},
				{Name: "udp:1.1.1.1", Kind: "udp", Server: "1.1.1.1", IPs: []string{"104.16.1.1"}},
				{Name: "doh:cloudflare", Kind: "doh", Server: "1.1.1.1", IPs: []string{"198.18.0.152"}},
			},
			Hijacked:     true,
			HijackReason: "系统解析 192.168.1.1 与参考 104.16.1.1 不一致",
		},
		Probes: model.ProbeResults{
			TCP: []model.TCPResult{{
				Mode:       "proxy",
				ViaProxy:   "http://user:s3cr3t@127.0.0.1:7890",
				ProxyKind:  "http-connect",
				OK:         true,
				DurationMs: 12,
				LocalAddr:  "192.168.1.10",
				RemoteAddr: "192.168.1.1",
				RemoteIP:   "192.168.1.1",
			}},
			HTTP: []model.HTTPResult{{
				Label:    "h1-envproxy",
				Mode:     "proxy",
				ViaProxy: "http://user:hunter2@127.0.0.1:7890",
				OK:       true,
				Status:   200,
			}},
		},
		Process: &model.ProcessInfo{
			Requested: "clash",
			PIDs:      []int{1004},
			Command:   "clash",
			Sockets: []model.Socket{{
				Command:    "clash",
				PID:        1004,
				User:       "devuser",
				Proto:      "TCP",
				LocalAddr:  "192.168.1.10",
				LocalPort:  50002,
				RemoteAddr: "203.0.113.9",
				RemotePort: 443,
				State:      "ESTABLISHED",
			}},
		},
		Findings: []model.Finding{{
			Severity: model.SevWarn,
			Code:     "ROUTE_CATCHALL_TUN",
			Detail:   "目标 192.168.1.1 命中聚合路由，网关 192.168.1.1，出接口 en0；用户 devuser 的进程持有连接",
			Action:   "把 100.101.102.103 从规则里排除，或改用规则模式",
		}},
		Verdict: "链路可用，但有 1 个风险点：ROUTE_CATCHALL_TUN（devuser）",
	}
}
