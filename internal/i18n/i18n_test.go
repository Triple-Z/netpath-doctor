package i18n_test

import (
	"bytes"
	"encoding/json"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/Triple-Z/netpath-doctor/internal/cli"
	"github.com/Triple-Z/netpath-doctor/internal/diagnose"
	"github.com/Triple-Z/netpath-doctor/internal/i18n"
	"github.com/Triple-Z/netpath-doctor/internal/model"
	"github.com/Triple-Z/netpath-doctor/internal/render"
)

// cjk matches a single Han ideograph. An English report must contain none.
var cjk = regexp.MustCompile("[\u4e00-\u9fff]")

func assertNoCJK(t *testing.T, what, s string) {
	t.Helper()
	if loc := cjk.FindStringIndex(s); loc != nil {
		// Show enough context to identify the offending message.
		start := loc[0] - 60
		if start < 0 {
			start = 0
		}
		end := loc[1] + 60
		if end > len(s) {
			end = len(s)
		}
		t.Fatalf("%s contains CJK at byte %d: %q", what, loc[0], s[start:end])
	}
}

// ------------------------------------------------------------ 1. catalogue parity

func TestCatalogParity(t *testing.T) {
	en := i18n.IDs(i18n.LangEN)
	zh := i18n.IDs(i18n.LangZH)

	enSet := map[i18n.MsgID]bool{}
	for _, id := range en {
		enSet[id] = true
	}
	zhSet := map[i18n.MsgID]bool{}
	for _, id := range zh {
		zhSet[id] = true
	}

	for _, id := range en {
		if !zhSet[id] {
			t.Errorf("id %q exists in enCatalog but not in zhCatalog", id)
		}
	}
	for _, id := range zh {
		if !enSet[id] {
			t.Errorf("id %q exists in zhCatalog but not in enCatalog", id)
		}
	}

	// No empty templates on either side.
	for _, lang := range []i18n.Lang{i18n.LangEN, i18n.LangZH} {
		for _, id := range i18n.IDs(lang) {
			tpl, ok := i18n.Template(lang, id)
			if !ok {
				t.Fatalf("%s/%s: template missing", lang, id)
			}
			if strings.TrimSpace(tpl) == "" {
				t.Errorf("%s/%s: empty template", lang, id)
			}
		}
	}

	// Every one of the 57 diagnosis rules must have a localised title on both
	// sides.
	if got, want := len(i18n.FindingCodes), 57; got != want {
		t.Fatalf("FindingCodes = %d, want %d", got, want)
	}
	seen := map[string]bool{}
	for _, code := range i18n.FindingCodes {
		if seen[code] {
			t.Errorf("duplicate finding code %q", code)
		}
		seen[code] = true
		titleID := i18n.FindingTitle(code)
		for _, lang := range []i18n.Lang{i18n.LangEN, i18n.LangZH} {
			if !i18n.Has(lang, titleID) {
				t.Errorf("%s: finding %q has no title", lang, code)
				continue
			}
			if tpl, _ := i18n.Template(lang, titleID); strings.TrimSpace(tpl) == "" {
				t.Errorf("%s: finding %q has an empty title", lang, code)
			}
		}
	}

	// And no finding.* key may reference a code we do not know about (that
	// would be a typo that silently never renders).
	for _, id := range en {
		s := string(id)
		if !strings.HasPrefix(s, "finding.") {
			continue
		}
		rest := strings.TrimPrefix(s, "finding.")
		code := rest
		if i := strings.Index(rest, "."); i >= 0 {
			code = rest[:i]
		}
		if !seen[code] {
			t.Errorf("catalogue key %q references unknown finding code %q", s, code)
		}
	}
}

// -------------------------------------------------------- 2. placeholder parity

func TestPlaceholderParity(t *testing.T) {
	for _, id := range i18n.IDs(i18n.LangEN) {
		enTpl, _ := i18n.Template(i18n.LangEN, id)
		zhTpl, ok := i18n.Template(i18n.LangZH, id)
		if !ok {
			continue // reported by TestCatalogParity
		}
		enVars := i18n.Placeholders(enTpl)
		zhVars := i18n.Placeholders(zhTpl)
		if len(enVars) != len(zhVars) {
			t.Errorf("%s: en placeholders %v != zh placeholders %v", id, enVars, zhVars)
			continue
		}
		for i := range enVars {
			if enVars[i] != zhVars[i] {
				t.Errorf("%s: en placeholders %v != zh placeholders %v", id, enVars, zhVars)
				break
			}
		}
	}
}

// ------------------------------------------------------- 3. English has zero CJK

// renderCatalogue renders every message of one language with ASCII dummy values,
// so the whole catalogue — not just the messages a fixture happens to hit — is
// checked.
func renderCatalogue(t *testing.T, lang i18n.Lang) map[i18n.MsgID]string {
	t.Helper()
	out := map[i18n.MsgID]string{}
	for _, id := range i18n.IDs(lang) {
		tpl, ok := i18n.Template(lang, id)
		if !ok {
			t.Fatalf("%s/%s: template missing", lang, id)
		}
		vars := i18n.Vars{}
		for _, name := range i18n.Placeholders(tpl) {
			vars[name] = "X-" + name
		}
		out[id] = i18n.T(lang, id, vars)
	}
	return out
}

func TestEnglishCatalogueHasZeroCJK(t *testing.T) {
	for id, msg := range renderCatalogue(t, i18n.LangEN) {
		assertNoCJK(t, "en/"+string(id), msg)
	}
}

func TestChineseCatalogueIsActuallyChinese(t *testing.T) {
	// A sanity check in the other direction: the zh catalogue must not have
	// silently become English.
	zh := renderCatalogue(t, i18n.LangZH)
	withCJK := 0
	for _, msg := range zh {
		if cjk.MatchString(msg) {
			withCJK++
		}
	}
	if withCJK < len(zh)/2 {
		t.Fatalf("only %d of %d zh messages contain CJK — the zh catalogue looks untranslated", withCJK, len(zh))
	}
}

// fullReport exercises every render section and as many diagnosis rules as one
// coherent report can.
func fullReport(lang i18n.Lang) *model.Report {
	return &model.Report{
		Tool:        "netpath-doctor",
		Version:     "0.1.0",
		GeneratedAt: time.Date(2026, 12, 22, 2, 0, 0, 0, time.UTC),
		Platform:    "darwin/arm64",
		Mode:        "target",
		Lang:        lang.String(),
		Target:      model.Target{Raw: "github.com:22", Host: "github.com", Port: 22, Scheme: "tcp"},
		Env: model.EnvProxy{
			HTTPProxy:  "http://127.0.0.1:7890",
			HTTPSProxy: "http://127.0.0.1:7890",
			AllProxy:   "socks5://127.0.0.1:1080",
			NoProxy:    "example.com",
			SetKeys:    []string{"HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY"},
		},
		SysProxy: &model.SystemProxy{
			HTTPEnabled: true, HTTPAddr: "127.0.0.1:8080",
			SOCKSEnabled: true, SOCKSAddr: "127.0.0.1:1080",
			PACEnabled: true, PACURL: "http://proxy.invalid/proxy.pac",
		},
		DNSConfig: &model.DNSConfig{Resolvers: []model.Resolver{
			{Index: 1, Nameservers: []string{"114.114.114.114"}, Reach: "0x00000002 (Reachable)"},
		}},
		Agents: []model.Agent{
			{PID: 1004, Kind: "mihomo", Name: "Clash Verge (mihomo core)"},
			{PID: 20003, Kind: "tailscale", Name: "Tailscale"},
		},
		Listeners: []model.Listener{{Command: "mihomo", PID: 1004, Addr: "127.0.0.1", Port: 7890}},
		DNS: model.DNSResult{
			Host:         "github.com",
			SystemIPs:    []string{"198.18.0.152", "2606:4700:4700::1111"},
			ReferenceIPs: []string{"140.82.121.4"},
			ReferenceVia: "doh:cloudflare-dns.com",
			FakeIP:       true,
			FakeIPReason: "198.18.0.152 is inside 198.18.0.0/15",
			Hijacked:     true,
			HijackReason: "the system resolver returned fake-IP 198.18.0.152",
			Sources: []model.DNSSource{
				{Name: "system", Kind: "system", IPs: []string{"198.18.0.152"}, DurationMs: 5},
				{Name: "udp:114.114.114.114", Kind: "udp", IPs: []string{"198.18.0.9"}, DurationMs: 1},
				{Name: "doh:cloudflare-dns.com", Kind: "doh", IPs: []string{"140.82.121.4"}, DurationMs: 500},
			},
		},
		Routes: []model.Route{{
			Queried: "198.18.0.152", Destination: "198.18.0.152", Gateway: "198.18.0.1",
			Interface: "utun1024", Flags: []string{"UP", "GATEWAY"}, MTU: 1500, Source: "route -n get",
		}},
		Interfaces: []model.Interface{{
			Name: "utun1024", Kind: "tun-fakeip", MTU: 1500, IPv4: []string{"198.18.0.1/30"},
		}},
		IPRules: []model.IPRule{
			{Priority: 100, From: "all", Action: "fwmark 0x1", Table: "100"},
		},
		Probes: model.ProbeResults{
			TCP: []model.TCPResult{
				{Mode: "direct", OK: true, DurationMs: 0.4, LocalAddr: "198.18.0.1:53571",
					RemoteAddr: "198.18.0.152:22", RemoteIP: "198.18.0.152", LocalAgent: true},
				{Mode: "proxy", OK: true, DurationMs: 12, ViaProxy: "http://127.0.0.1:7890", ProxyKind: "http-connect"},
			},
			Banner: model.BannerResult{Attempted: true, DurationMs: 8000, Err: "i/o timeout"},
			TLS: model.TLSResult{
				Attempted: true, OK: true, Verified: true, Version: "TLS1.3",
				CipherSuite: "TLS_AES_128_GCM_SHA256", ALPN: "h2",
				LeafSubject: "CN=github.com", LeafIssuer: "CN=DigiCert", ChainLen: 2, DurationMs: 42,
			},
			TLSViaProxy: &model.TLSResult{
				Attempted: true, OK: true, MITMSuspect: true,
				MITMReason: "self-signed", LeafSubject: "CN=github.com", LeafIssuer: "CN=mitmproxy",
			},
			HTTP: []model.HTTPResult{
				{Label: "h1-direct", Mode: "direct", OK: true, Status: 200, StatusText: "OK", Proto: "HTTP/1.1", Server: "GitHub.com"},
				{Label: "h2-direct", Mode: "direct", SkippedReason: "skipped"},
			},
			WS: model.WSResult{Attempted: true, Status: 404, Path: "/ws", Note: "not offered", DurationMs: 10},
			SSE: model.SSEResult{
				Attempted: true, Status: 401, Path: "/events", ContentType: "application/json",
				Note: "auth", DurationMs: 20,
			},
		},
		DurationMs: 8700,
	}
}

func fullAttribution(lang i18n.Lang) diagnose.Attribution {
	return diagnose.AttributeInterface(
		lang,
		&model.Interface{Name: "utun1024", Kind: "tun-fakeip", IPv4: []string{"198.18.0.1/30"}},
		&model.Route{Gateway: "198.18.0.1", Interface: "utun1024"},
		[]model.Agent{{PID: 1004, Kind: "mihomo", Name: "Clash Verge (mihomo core)"}},
		[]string{"Wi-Fi", "Tailscale"},
	)
}

func TestEnglishOutputHasZeroCJK(t *testing.T) {
	// ---- every catalogue message -------------------------------------
	for id, msg := range renderCatalogue(t, i18n.LangEN) {
		assertNoCJK(t, "en/"+string(id), msg)
	}

	// ---- a full report through Analyze + Render + JSON ---------------
	r := fullReport(i18n.LangEN)
	attr := fullAttribution(i18n.LangEN)
	assertNoCJK(t, "attribution", attr.Owner+"|"+attr.Basis)

	findings, verdict := diagnose.Analyze(diagnose.Input{
		Report:         r,
		Attribution:    attr,
		ProxyReachable: map[int]bool{7890: true, 1080: false},
		Services:       []string{"Wi-Fi", "Tailscale"},
		EnableWS:       true,
		EnableSSE:      true,
		TLSExpected:    true,
		Lang:           i18n.LangEN,
	})
	if len(findings) == 0 {
		t.Fatal("the fixture must produce findings")
	}
	for _, f := range findings {
		assertNoCJK(t, "finding "+f.Code, f.Title+"|"+f.Detail+"|"+f.Action)
	}
	assertNoCJK(t, "verdict", verdict)

	r.Findings = findings
	r.Verdict = verdict

	out := render.Render(r, attr, render.Options{Color: true, Lang: i18n.LangEN})
	assertNoCJK(t, "Render", out)

	b, err := render.JSON(r, attr)
	if err != nil {
		t.Fatalf("JSON: %v", err)
	}
	assertNoCJK(t, "JSON", string(b))

	var decoded map[string]any
	if err := json.Unmarshal(b, &decoded); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if decoded["lang"] != "en" {
		t.Fatalf("lang = %v, want \"en\"", decoded["lang"])
	}

	// ---- the CLI: --help, the usage error path and --json ------------
	var stdout, stderr bytes.Buffer
	if code := cli.Run([]string{"--lang", "en", "--help"}, &stdout, &stderr); code != 0 {
		t.Fatalf("--lang en --help: exit code = %d, stderr = %s", code, stderr.String())
	}
	assertNoCJK(t, "--lang en --help", stdout.String()+stderr.String())
	if !strings.Contains(stderr.String(), "Usage:") {
		t.Fatalf("--help must print the English usage:\n%s", stderr.String())
	}

	stdout.Reset()
	stderr.Reset()
	if code := cli.Run([]string{"--lang", "en", "--no-such-flag", "example.com"}, &stdout, &stderr); code != 2 {
		t.Fatalf("unknown flag: exit code = %d", code)
	}
	assertNoCJK(t, "--lang en <bad flag>", stdout.String()+stderr.String())

	stdout.Reset()
	stderr.Reset()
	// Process mode never touches the network, so this is a deterministic
	// end-to-end run of the whole pipeline in English.
	const bogusProc = "netpath-doctor-i18n-no-such-process-zzz"
	if code := cli.Run([]string{"--lang", "en", "--json", "--proc", bogusProc}, &stdout, &stderr); code != 0 {
		t.Fatalf("--lang en --json: exit code = %d, stderr = %s", code, stderr.String())
	}
	assertNoCJK(t, "--lang en --json", stdout.String()+stderr.String())

	var cliReport map[string]any
	if err := json.Unmarshal(stdout.Bytes(), &cliReport); err != nil {
		t.Fatalf("cli --json output is not JSON: %v\n%s", err, stdout.String())
	}
	if cliReport["lang"] != "en" {
		t.Fatalf("cli --json lang = %v, want \"en\"", cliReport["lang"])
	}
}

// TestChineseOutputHasCJK is the mirror image: the same report in zh must be
// Chinese, and must not silently fall back to English.
func TestChineseOutputHasCJK(t *testing.T) {
	r := fullReport(i18n.LangZH)
	attr := fullAttribution(i18n.LangZH)
	findings, verdict := diagnose.Analyze(diagnose.Input{
		Report:         r,
		Attribution:    attr,
		ProxyReachable: map[int]bool{7890: true},
		EnableWS:       true,
		EnableSSE:      true,
		TLSExpected:    true,
		Lang:           i18n.LangZH,
	})
	r.Findings = findings
	r.Verdict = verdict

	out := render.Render(r, attr, render.Options{Color: false, Lang: i18n.LangZH})
	for _, want := range []string{"诊断结论", "总结", "环境变量代理", "DNS 解析链", "SSE 流式保活"} {
		if !strings.Contains(out, want) {
			t.Errorf("zh output is missing %q", want)
		}
	}
	if !cjk.MatchString(verdict) {
		t.Errorf("zh verdict is not Chinese: %q", verdict)
	}
}

// ---------------------------------------------------------------- lang detect

func TestParseNormalisation(t *testing.T) {
	cases := []struct {
		in   string
		want i18n.Lang
		ok   bool
	}{
		{"en", i18n.LangEN, true},
		{"EN", i18n.LangEN, true},
		{"en-US", i18n.LangEN, true},
		{"en_GB.UTF-8", i18n.LangEN, true},
		{"zh", i18n.LangZH, true},
		{"ZH", i18n.LangZH, true},
		{"zh-CN", i18n.LangZH, true},
		{"zh_CN.UTF-8", i18n.LangZH, true},
		{"zh-Hans", i18n.LangZH, true},
		{"zh-TW", i18n.LangZH, true},
		{"", "", false},
		{"C", "", false},
		{"POSIX", "", false},
		{"fr_FR.UTF-8", "", false},
	}
	for _, tc := range cases {
		got, ok := i18n.Parse(tc.in)
		if ok != tc.ok || (ok && got != tc.want) {
			t.Errorf("Parse(%q) = (%q, %v), want (%q, %v)", tc.in, got, ok, tc.want, tc.ok)
		}
	}
}

func TestDetectPrecedence(t *testing.T) {
	env := func(m map[string]string) func(string) string {
		return func(k string) string { return m[k] }
	}

	cases := []struct {
		name  string
		args  []string
		env   map[string]string
		want  i18n.Lang
		isErr bool
	}{
		{name: "default is en", want: i18n.LangEN},
		{name: "flag beats env", args: []string{"--lang", "zh"}, env: map[string]string{"NETPATH_LANG": "en"}, want: i18n.LangZH},
		{name: "flag equals form", args: []string{"--lang=zh"}, want: i18n.LangZH},
		{name: "single dash form", args: []string{"-lang", "zh"}, want: i18n.LangZH},
		{name: "single dash equals form", args: []string{"-lang=zh"}, want: i18n.LangZH},
		{name: "dedicated env", env: map[string]string{"NETPATH_LANG": "zh"}, want: i18n.LangZH},
		{name: "lc_all beats lang", env: map[string]string{"LC_ALL": "zh_CN.UTF-8", "LANG": "en_US.UTF-8"}, want: i18n.LangZH},
		{name: "lc_messages beats lang", env: map[string]string{"LC_MESSAGES": "zh_CN.UTF-8", "LANG": "en_US.UTF-8"}, want: i18n.LangZH},
		{name: "lang used last", env: map[string]string{"LANG": "zh_CN.UTF-8"}, want: i18n.LangZH},
		{name: "C locale falls through", env: map[string]string{"LC_ALL": "C", "LANG": "zh_CN.UTF-8"}, want: i18n.LangZH},
		{name: "C.UTF-8 falls through", env: map[string]string{"LC_ALL": "C.UTF-8", "LANG": "zh_CN.UTF-8"}, want: i18n.LangZH},
		{name: "POSIX falls through", env: map[string]string{"LC_ALL": "POSIX", "LANG": "zh_CN.UTF-8"}, want: i18n.LangZH},
		{name: "empty falls through", env: map[string]string{"LC_ALL": "", "LANG": "zh_CN.UTF-8"}, want: i18n.LangZH},
		{name: "unknown locale falls back to en", env: map[string]string{"LANG": "fr_FR.UTF-8"}, want: i18n.LangEN},
		{name: "unknown flag value is an error", args: []string{"--lang", "fr"}, want: i18n.LangEN, isErr: true},
		{name: "flag without value is an error", args: []string{"--lang"}, want: i18n.LangEN, isErr: true},
		{name: "unknown NETPATH_LANG is an error", env: map[string]string{"NETPATH_LANG": "fr"}, want: i18n.LangEN, isErr: true},
		{name: "terminator stops the scan", args: []string{"--", "--lang", "zh"}, want: i18n.LangEN},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, err := i18n.Detect(tc.args, env(tc.env))
			if (err != nil) != tc.isErr {
				t.Fatalf("Detect err = %v, wantErr = %v", err, tc.isErr)
			}
			if got != tc.want {
				t.Fatalf("Detect = %q, want %q", got, tc.want)
			}
		})
	}
}

func TestSubstitutionIsSinglePass(t *testing.T) {
	// A value that itself looks like a placeholder must be inserted literally:
	// the expansion scans the template, never the substituted output.
	got := i18n.T(i18n.LangEN, i18n.MsgErrParseURL, i18n.Vars{
		"url": "{err}", "err": "boom",
	})
	if want := "cannot parse URL {err}: boom"; got != want {
		t.Fatalf("T = %q, want %q", got, want)
	}
}

func TestUnknownIDDegradesToKey(t *testing.T) {
	const missing i18n.MsgID = "no.such.key"
	if got := i18n.T(i18n.LangEN, missing); got != string(missing) {
		t.Fatalf("T(missing) = %q, want the raw key", got)
	}
}
