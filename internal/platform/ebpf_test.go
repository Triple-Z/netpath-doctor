//go:build unix

package platform

import (
	"context"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/Triple-Z/netpath-doctor/internal/ktrace"
)

// fakeHelper writes a shell script that plays the helper.
func fakeHelper(t *testing.T, body string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), HelperName)
	if err := os.WriteFile(p, []byte("#!/bin/sh\n"+body+"\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	return p
}

const (
	ready   = `echo '{"type":"ready","protocol":1,"features":["tcp_state","retransmit","reset","drop_reason","device_path"]}'`
	event   = `echo '{"type":"event","event":{"kind":"state","ts":1,"conn":1,"old":7,"new":2}}'`
	waitEOF = `cat >/dev/null`
	summary = `echo '{"type":"summary","lost":3,"now":99}'`
)

func run1(t *testing.T, o TraceOptions, during func()) ktrace.Capture {
	t.Helper()
	if os.Geteuid() == 0 {
		t.Skip("root only starts root-owned helpers")
	}
	o.Mode, o.Limit = ktrace.ModeProbe, time.Minute
	tr := startTrace(context.Background(), o, 2*time.Second)
	if during != nil && tr.Running() {
		during()
	}
	return tr.Stop()
}

func TestTraceCleanRun(t *testing.T) {
	c := run1(t, TraceOptions{Helper: fakeHelper(t, ready+"\n"+event+"\n"+waitEOF+"\n"+event+"\n"+summary)}, nil)
	if c.ReasonCode != "" || len(c.Features) != 5 || len(c.Events) != 2 || c.Lost != 3 || c.End != 99 {
		t.Errorf("%+v", c)
	}
}

// Every way in which the helper itself can say no.
func TestTraceReportsHelperReasons(t *testing.T) {
	for _, reason := range []string{ktrace.ReasonNoPermission, ktrace.ReasonNoBTF, ktrace.ReasonKernelUnsupported,
		ktrace.ReasonLockdown, ktrace.ReasonPIDNamespace, ktrace.ReasonProcessNotFound, ktrace.ReasonLoadFailed, ktrace.ReasonVersionMismatch} {
		c := run1(t, TraceOptions{Helper: fakeHelper(t, `echo '{"type":"error","protocol":1,"reason_code":"`+reason+`","error":"why\u001b[31m"}'; exit 1`)}, nil)
		if c.ReasonCode != reason || c.Err != "why [31m" || len(c.Features) != 0 {
			t.Errorf("%s: %+v", reason, c)
		}
	}
}

func TestTraceStartFailures(t *testing.T) {
	notExecutable := fakeHelper(t, "")
	if err := os.Chmod(notExecutable, 0o644); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct{ name, helper, reason string }{
		{"missing", filepath.Join(t.TempDir(), "nope"), ktrace.ReasonHelperNotFound},
		{"directory", t.TempDir(), ktrace.ReasonHelperNotFound},
		{"not executable", notExecutable, ktrace.ReasonHelperNotFound},
		{"other protocol", fakeHelper(t, `echo '{"type":"ready","protocol":2,"features":["tcp_state"]}'; cat >/dev/null`), ktrace.ReasonVersionMismatch},
		{"not our program", fakeHelper(t, "echo hello"), ktrace.ReasonHelperExited},
		{"silent exit", fakeHelper(t, "exit 3"), ktrace.ReasonHelperExited},
		{"never ready", fakeHelper(t, "exec sleep 60"), ktrace.ReasonTimeout},
		{"unknown reason", fakeHelper(t, `echo '{"type":"error","reason_code":"alice"}'`), ktrace.ReasonLoadFailed},
	} {
		if c := run1(t, TraceOptions{Helper: tc.helper}, nil); c.ReasonCode != tc.reason || len(c.Features) != 0 {
			t.Errorf("%s: %+v", tc.name, c)
		}
	}
}

// What was seen before a crash is kept, but the trace is marked.
func TestTraceEndsEarly(t *testing.T) {
	for name, body := range map[string]string{
		"crash":   ready + "\n" + event + "\nkill -9 $$",
		"signal":  ready + "\n" + event + "\n" + summary, // a clean stop nobody asked for
		"garbage": ready + "\n" + event + "\necho oops; exit 0",
	} {
		c := run1(t, TraceOptions{Helper: fakeHelper(t, body)}, func() { time.Sleep(300 * time.Millisecond) })
		if c.ReasonCode != ktrace.ReasonHelperExited || len(c.Events) != 1 || len(c.Features) != 5 {
			t.Errorf("%s: %+v", name, c)
		}
	}
}

func TestTraceTimeLimitOfTheHelper(t *testing.T) {
	c := run1(t, TraceOptions{Helper: fakeHelper(t, ready+"\n"+`echo '{"type":"error","reason_code":"timeout","error":"limit"}'`)},
		func() { time.Sleep(300 * time.Millisecond) })
	if c.ReasonCode != ktrace.ReasonTimeout || c.Err != "limit" {
		t.Errorf("%+v", c)
	}
}

func TestTracePartial(t *testing.T) {
	c := run1(t, TraceOptions{Helper: fakeHelper(t,
		`echo '{"type":"ready","protocol":1,"features":["tcp_state","made_up"],"reason_code":"kernel_unsupported","error":"old"}'`+"\n"+waitEOF+"\n"+summary)}, nil)
	if c.ReasonCode != ktrace.ReasonKernelUnsupported || c.Err != "old" || strings.Join(c.Features, ",") != "tcp_state" {
		t.Errorf("%+v", c)
	}
}

// The environment may hold proxy credentials and is none of its business.
func TestHelperGetsNoEnvironment(t *testing.T) {
	t.Setenv("HTTPS_PROXY", "http://user:secret@proxy")
	c := run1(t, TraceOptions{Helper: fakeHelper(t, `echo '{"type":"error","reason_code":"load_failed","error":"['"$HTTPS_PROXY"']"}'`)}, nil)
	if c.Err != "[]" {
		t.Errorf("%+v", c)
	}
}

func TestStartTraceNeedsLinux(t *testing.T) {
	if runtime.GOOS == "linux" {
		t.Skip()
	}
	if c := StartTrace(context.Background(), TraceOptions{}).Stop(); c.ReasonCode != ktrace.ReasonNotLinux {
		t.Errorf("%+v", c)
	}
}

// Root must not start a file that another user could have written.
func TestUntrustedHelper(t *testing.T) {
	p := fakeHelper(t, "")
	if os.Geteuid() == 0 {
		if err := os.Chown(p, 65534, 0); err != nil {
			t.Fatal(err)
		}
	}
	if _, reason, err := findHelper(p, true); reason != ktrace.ReasonHelperUntrusted {
		t.Errorf("reason = %q, err = %v", reason, err)
	}
	// Reaching it through a symlink changes nothing.
	link := filepath.Join(t.TempDir(), "link")
	if err := os.Symlink(p, link); err != nil {
		t.Fatal(err)
	}
	if _, reason, _ := findHelper(link, true); reason != ktrace.ReasonHelperUntrusted {
		t.Errorf("symlink: reason = %q", reason)
	}
	if real, _, err := findHelper("/bin/sh", true); err != nil {
		t.Errorf("a system binary is trusted: %q %v", real, err)
	}
}

func TestSocketCookieIsStable(t *testing.T) {
	if runtime.GOOS == "linux" && SocketCookie(^uintptr(0)) != 0 {
		t.Error("a bad descriptor has no cookie")
	}
}
