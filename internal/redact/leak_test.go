package redact_test

import (
	"encoding/json"
	"fmt"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/Triple-Z/netpath-doctor/internal/cli"
	"github.com/Triple-Z/netpath-doctor/internal/diagnose"
	"github.com/Triple-Z/netpath-doctor/internal/i18n"
	"github.com/Triple-Z/netpath-doctor/internal/model"
	"github.com/Triple-Z/netpath-doctor/internal/redact"
	"github.com/Triple-Z/netpath-doctor/internal/render"
)

// machineFields are the enum-like fields that redaction must never rewrite.
// Every other string reachable from the report is treated as sensitive, so a
// newly added field is covered by TestShareNoFieldLeaks without any edit here.
var machineFields = map[string]bool{
	"Report.Tool": true, "Report.Version": true, "Report.Platform": true,
	"Report.Mode": true, "Report.Lang": true,
	"Finding.Severity": true, "Finding.Code": true, "Finding.Layer": true,
	"Target.Scheme": true, "EnvProxy.SetKeys": true,
	"Agent.Kind": true, "Interface.Kind": true,
	"Socket.Proto": true, "Socket.Family": true, "Socket.State": true,
	"Listener.Proto": true, "DNSSource.Kind": true,
	"TCPResult.Mode": true, "TCPResult.ProxyKind": true,
	"TLSResult.Version": true, "TLSResult.CipherSuite": true, "TLSResult.ALPN": true,
	"HTTPResult.Label": true, "HTTPResult.Mode": true, "HTTPResult.Proto": true,
	"Attribution.Kind": true, "Attribution.Confidence": true, "Attribution.Evidence": true,
	"TCPResult.RTTScope": true,
	"KernelTrace.Status": true, "KernelTrace.ReasonCode": true, "KernelTrace.Features": true,
	"KernelFlow.Scope": true, "KernelFlow.Mode": true, "KernelFlow.Outcome": true,
	"KernelFlow.Reset": true, "KernelDrop.Direction": true,
}

type leaf struct {
	path, field string
	set         func(string)
	get         func() string
}

// fill allocates every pointer, slice and map below v and returns its string
// leaves. An unsupported kind fails the test, so it cannot be skipped silently.
func fill(t *testing.T, v reflect.Value, path, field string) []leaf {
	t.Helper()
	switch v.Kind() {
	case reflect.String:
		return []leaf{{path, field, v.SetString, v.String}}
	case reflect.Ptr:
		v.Set(reflect.New(v.Type().Elem()))
		return fill(t, v.Elem(), path, field)
	case reflect.Struct:
		if v.Type() == reflect.TypeOf(time.Time{}) {
			return nil
		}
		var out []leaf
		for i := 0; i < v.NumField(); i++ {
			f := v.Type().Field(i)
			out = append(out, fill(t, v.Field(i), path+"."+f.Name, v.Type().Name()+"."+f.Name)...)
		}
		return out
	case reflect.Slice:
		v.Set(reflect.MakeSlice(v.Type(), 1, 1))
		return fill(t, v.Index(0), path+"[0]", field)
	case reflect.Map:
		m, k := reflect.MakeMap(v.Type()), reflect.ValueOf("X-Sample")
		v.Set(m)
		return []leaf{{path + "[X-Sample]", field,
			func(s string) { m.SetMapIndex(k, reflect.ValueOf(s)) },
			func() string { return m.MapIndex(k).String() }}}
	case reflect.Bool:
		v.SetBool(true)
	case reflect.Int, reflect.Int64, reflect.Float64:
	default:
		t.Fatalf("%s: kind %s is not covered by redaction", path, v.Kind())
	}
	return nil
}

func filled(t *testing.T) (*model.Report, *diagnose.Attribution, []leaf) {
	t.Helper()
	rep, attr := &model.Report{}, &diagnose.Attribution{}
	leaves := fill(t, reflect.ValueOf(rep).Elem(), "Report", "")
	leaves = append(leaves, fill(t, reflect.ValueOf(attr).Elem(), "Attribution", "")...)
	rep.Mode, rep.Lang = "target", "en"
	rep.Target = model.Target{Raw: "https://api.openai.com", Host: "api.openai.com", Port: 443, Scheme: "https"}
	rep.DNS.Host = "api.openai.com"
	return rep, attr, leaves
}

func outputs(t *testing.T, rep *model.Report, attr diagnose.Attribution) map[string]string {
	t.Helper()
	b, err := render.JSON(rep, attr)
	if err != nil {
		t.Fatal(err)
	}
	return map[string]string{"json": unescapeJSON(t, b), "text": render.Render(rep, attr, render.Options{Lang: i18n.LangEN})}
}

// TestShareNoFieldLeaks puts one private value at a time into every string field
// of the report and checks both output formats.
func TestShareNoFieldLeaks(t *testing.T) {
	secrets := map[string][]string{ // value -> fragments that must disappear
		"tail0a1b2.ts.net":                            {"tail0a1b2"},
		"git.alice-home.example.net":                  {"alice-home", "example.net"},
		"nas-alice.local":                             {"nas-alice"},
		"dial tcp 192.168.77.9:443: connect: refused": {"192.168.77.9"},
		"udp:192.168.77.9":                            {"192.168.77.9"},
		"peer 203.0.113.77: i/o timeout":              {"203.0.113.77"},
		"fd7a:115c:a1e0::77":                          {"a1e0::77"},
		"ether 02:11:22:33:44:77":                     {"02:11:22:33:44:77"},
		"/Users/alice/x":                              {"alice"},
		"lookup git.alice-home.example.net on 192.168.77.9:53: no such host": {"alice-home", "192.168.77.9"},
	}
	_, _, probe := filled(t)
	for i := range probe {
		if machineFields[probe[i].field] {
			continue
		}
		for value, gone := range secrets {
			if probe[i].path == "Report.Target.Host" && value == "git.alice-home.example.net" {
				continue // a public target the user named stays readable
			}
			rep, attr, leaves := filled(t)
			leaves[i].set(value)
			cli.ApplyRedaction(rep, attr, &cli.Options{Redact: true})
			out := outputs(t, rep, *attr)
			out["field"] = leaves[i].get() // also covers fields tagged json:"-"
			for format, text := range out {
				for _, g := range gone {
					if strings.Contains(text, g) {
						t.Errorf("%s = %q: %s output leaks %q", leaves[i].path, value, format, g)
					}
				}
			}
		}
	}
}

// TestShareKeepsMachineFields makes identities collide with enum values.
func TestShareKeepsMachineFields(t *testing.T) {
	rep, attr, leaves := filled(t)
	want := map[string]string{}
	for _, l := range leaves {
		if machineFields[l.field] {
			if l.get() == "" {
				l.set("local")
			}
			want[l.path] = l.get()
		}
	}
	rep.Findings[0].Code = "TCP_ANSWERED_LOCALLY"
	want["Report.Findings[0].Code"] = "TCP_ANSWERED_LOCALLY"
	rep.Agents[0].User = "target"
	rep.Env.NoProxy = "local,en,https"
	rep.Verdict = "risks: TCP_ANSWERED_LOCALLY, ENV_PROXY_NONE"
	rep.DNSConfig.Resolvers = []model.Resolver{{Domain: "local"}, {Domain: "proxy"}}
	cli.ApplyRedaction(rep, attr, &cli.Options{Redact: true})
	for _, l := range leaves {
		if w, ok := want[l.path]; ok && l.get() != w {
			t.Errorf("%s = %q, want %q", l.path, l.get(), w)
		}
	}
	if rep.Verdict != "risks: TCP_ANSWERED_LOCALLY, ENV_PROXY_NONE" {
		t.Errorf("verdict codes rewritten: %q", rep.Verdict)
	}
	if got := rep.DNSConfig.Resolvers[0].Domain; got != "local" {
		t.Errorf("the mDNS zone identifies nobody and must stay, got %q", got)
	}
}

// TestShareKeepsMessages proves that detection does not fire on our own prose.
func TestShareKeepsMessages(t *testing.T) {
	for _, lang := range []i18n.Lang{i18n.LangEN, i18n.LangZH} {
		for _, id := range i18n.IDs(lang) {
			msg, _ := i18n.Template(lang, id)
			if got := redact.ShareText(msg); got != msg {
				t.Errorf("%s %v rewritten:\n got %q\nwant %q", lang, id, got, msg)
			}
		}
	}
}

func TestShareSplitDNSDomains(t *testing.T) {
	rep := shareReport()
	rep.DNSConfig = &model.DNSConfig{Resolvers: []model.Resolver{
		{Domain: "local"}, {Domain: "254.169.in-addr.arpa"},
		{Domain: "tail0a1b2.ts.net"}, {Domain: "home.alice.example"}, {Domain: "alicecorp"},
	}}
	rep.Findings[0].Detail = "local proxy; host nas.home.alice.example and HOME.alice.example. via alicecorp, not xhome.alice.examples"
	redact.RedactForShare(rep)
	r := rep.DNSConfig.Resolvers
	if r[0].Domain != "local" || r[1].Domain != "254.169.in-addr.arpa" {
		t.Errorf("standard mDNS zones must stay: %+v", r[:2])
	}
	for _, x := range r[2:] {
		if !strings.HasPrefix(x.Domain, "<internal-domain#") {
			t.Errorf("split-DNS domain leaked: %q", x.Domain)
		}
	}
	d := rep.Findings[0].Detail
	if !strings.HasPrefix(d, "local proxy; ") || strings.Contains(d, "nas") || strings.Contains(strings.ToLower(d), " home.alice") || strings.Contains(d, "alicecorp") {
		t.Errorf("detail = %q", d)
	}
	if !strings.Contains(d, "and "+r[3].Domain+".") || !strings.Contains(d, "via "+r[4].Domain+",") {
		t.Errorf("tokens are not consistent with the resolver list: %q", d)
	}
}

func TestShareTargets(t *testing.T) {
	for _, tc := range []struct {
		host, resolver string
		keep           bool
	}{
		{"api.openai.com", "", true},
		{"www.example.com", "", true},
		{"github.com", "github.com", true},
		{"git.corp.example.com", "", false},
		{"git.example.com", "example.com", false},
		{"nas.local", "", false},
		{"gitlab", "", false},
		{"web.tail0a1b2.ts.net", "", false},
	} {
		t.Run(tc.host, func(t *testing.T) {
			rep := &model.Report{Mode: "target", Target: model.Target{Raw: "https://" + tc.host + "/x", Host: tc.host}}
			rep.DNS.Host = tc.host
			rep.DNSConfig = &model.DNSConfig{Resolvers: []model.Resolver{{Domain: tc.resolver}}}
			rep.Verdict = "cannot reach " + tc.host + ":443"
			redact.RedactForShare(rep)
			b, _ := json.Marshal(rep)
			if got := strings.Contains(rep.Target.Raw+rep.Target.Host+rep.DNS.Host+rep.Verdict, tc.host); got != tc.keep {
				t.Errorf("kept = %v, want %v: %s", got, tc.keep, b)
			}
			if !tc.keep && !strings.Contains(rep.Verdict, rep.Target.Host) {
				t.Errorf("inconsistent tokens: %q vs %q", rep.Verdict, rep.Target.Host)
			}
		})
	}
}

func TestShareHostsAndIdentity(t *testing.T) {
	rep := shareReport()
	rep.Env.HTTPProxy = "http://proxybox:3128"
	rep.Env.NoProxy = "localhost,127.0.0.1,gitlab,.alice.example,github.com"
	rep.SysProxy = &model.SystemProxy{HTTPAddr: "squid01:3128", Raw: "ExceptionsList : <array> {\n 0 : buildbox\n}"}
	rep.Probes.TLS.LeafSubject = "CN=alicenas, O=Example"
	rep.Probes.TLS.VerifyErr = "x509: certificate is valid for alicenas, box.alice.example, not api.example"
	rep.Probes.HTTP[0].Headers = map[string]string{"Via": "1.1 squid01 (squid/5.7), 1.1 varnish", "X-Cache": "MISS from squid01"}
	rep.Findings[0].Detail = "svc.alice.example mail bob@alice.example on alices-macbook; /tmp/alice.sock /home/张三/x"
	rep.Probes.TCP[0].Err = "lookup proxybox: no such host; dnsbox refused"
	rep.DNS.Sources[2].Name = "doh:dnsbox"
	rep.Agents[0].User = "alice"
	r := redact.New(true)
	r.AddHost("alices-macbook.local")
	r.AddUser("alice")
	r.Apply(rep)
	b, _ := json.Marshal(rep)
	for _, leak := range []string{"proxybox", "dnsbox", "gitlab", "squid01", "buildbox", "alicenas", "alice", "bob", "张三"} {
		if strings.Contains(string(b), leak) {
			t.Errorf("leaks %q", leak)
		}
	}
	for _, keep := range []string{"localhost", "github.com", "varnish", "squid/5.7", "MISS from"} {
		if !strings.Contains(string(b), keep) {
			t.Errorf("lost %q", keep)
		}
	}
	if t.Failed() {
		t.Log(string(b))
	}
}

func TestShareAddressSpans(t *testing.T) {
	for in, want := range map[string]string{
		"dial tcp 10.0.0.1:443: refused": "dial tcp <lan-ip#1>:443: refused",
		"10.0.0.1: timeout":              "<lan-ip#1>: timeout",
		"at 10.0.0.1:53.":                "at <lan-ip#1>:53.",
		"udp:10.0.0.1":                   "udp:<lan-ip#1>",
		"10.0.0.1.443":                   "<lan-ip#1>.443",
		"2:11:22:33:44:5":                "<redacted-mac>",
		"enx021122334455":                "enx<redacted-mac>",
		"[2001:db8::1]:443: refused":     "[<pub-ip#1>]:443: refused",
		"127.0.0.1:7890: refused":        "127.0.0.1:7890: refused",
		"12:34:56":                       "12:34:56",
	} {
		if got := redact.ShareText(in); got != want {
			t.Errorf("ShareText(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestShareFilledReportIsIdempotent(t *testing.T) {
	rep, attr, leaves := filled(t)
	for i, l := range leaves {
		if !machineFields[l.field] && !strings.HasPrefix(l.path, "Report.Target") {
			l.set(fmt.Sprintf("h%d.alice.example 10.0.0.%d bob@alice.example", i%7, i%7+1))
		}
	}
	cli.ApplyRedaction(rep, attr, &cli.Options{Redact: true})
	first := outputs(t, rep, *attr)["json"]
	cli.ApplyRedaction(rep, attr, &cli.Options{Redact: true})
	if second := outputs(t, rep, *attr)["json"]; first != second {
		t.Errorf("second pass changed the report:\n%s\n%s", first, second)
	}
}
