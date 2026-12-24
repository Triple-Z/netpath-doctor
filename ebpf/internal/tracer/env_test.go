//go:build linux

package tracer

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/btf"
	"golang.org/x/sys/unix"

	"github.com/Triple-Z/netpath-doctor/internal/ktrace"
)

func host(t *testing.T, files map[string]string) Host {
	t.Helper()
	root := t.TempDir()
	for p, s := range files {
		p = filepath.Join(root, p)
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(s), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	return Host{Root: root}
}

func TestCheck(t *testing.T) {
	const (
		all     = "Name:\tx\nCapEff:\t000001ffffffffff\n"
		two     = "CapEff:\t000000c000000000\n" // CAP_PERFMON and CAP_BPF
		onlyBPF = "CapEff:\t0000008000000000\n"
		admin   = "CapEff:\t0000000000200000\n"
		none    = "CapEff:\t0000000000000000\n"
	)
	for _, tc := range []struct{ name, status, lockdown, btf, want string }{
		{"root", all, "[none] integrity confidentiality", "x", ""},
		{"file capabilities", two, "none [integrity] confidentiality", "x", ""},
		{"CAP_SYS_ADMIN", admin, "", "x", ""},
		{"one capability", onlyBPF, "", "x", ktrace.ReasonNoPermission},
		{"no capability", none, "", "x", ktrace.ReasonNoPermission},
		{"confidentiality", all, "none integrity [confidentiality]", "x", ktrace.ReasonLockdown},
		{"no BTF", all, "", "", ktrace.ReasonNoBTF},
	} {
		files := map[string]string{"/proc/self/status": tc.status}
		if tc.lockdown != "" {
			files["/sys/kernel/security/lockdown"] = tc.lockdown
		}
		if tc.btf != "" {
			files["/sys/kernel/btf/vmlinux"] = tc.btf
		}
		got := ""
		if f := host(t, files).Check(); f != nil {
			got = f.Reason
		}
		if got != tc.want {
			t.Errorf("%s: %q, want %q", tc.name, got, tc.want)
		}
	}
}

func TestOwned(t *testing.T) {
	h := host(t, map[string]string{
		"/proc/10/status": "Uid:\t1000\t1000\t1000\t1000\n",
		"/proc/11/status": "Uid:\t0\t0\t0\t0\n",
		"/proc/12/status": "Uid:\t1000\t0\t0\t0\n", // a set-uid program the user started
		"/proc/13/status": "garbage",
	})
	pids := []int{10, 11, 12, 13, 14}
	if own, foreign := h.Owned(pids, 1000); !reflect.DeepEqual(own, []int{10}) || foreign != 3 {
		t.Errorf("user: %v %d", own, foreign)
	}
	if own, foreign := h.Owned(pids, 0); !reflect.DeepEqual(own, []int{10, 11, 12, 13}) || foreign != 0 {
		t.Errorf("root: %v %d", own, foreign)
	}
}

func TestClassify(t *testing.T) {
	for _, tc := range []struct {
		err  error
		want string
	}{
		{fmt.Errorf("load: %w (MEMLOCK may be too low, consider rlimit.RemoveMemlock)", unix.EPERM), ktrace.ReasonNoPermission},
		{fmt.Errorf("x: %w", ebpf.ErrNotSupported), ktrace.ReasonKernelUnsupported},
		{fmt.Errorf("x: %w", btf.ErrNotFound), ktrace.ReasonKernelUnsupported},
		{&ebpf.VerifierError{Cause: unix.EACCES, Log: []string{"func#0", "R3 type=scalar expected=fp"}}, ktrace.ReasonKernelUnsupported},
		{&ebpf.VerifierError{Cause: unix.EINVAL, Log: []string{"program of this type cannot use helper bpf_probe_read_kernel#113"}}, ktrace.ReasonLockdown},
		{&Failure{ktrace.ReasonTimeout, "x"}, ktrace.ReasonTimeout},
		{errors.New("other"), ktrace.ReasonLoadFailed},
	} {
		f := Classify(tc.err)
		if f.Reason != tc.want || strings.Contains(f.Text, "MEMLOCK") {
			t.Errorf("%v: %+v, want %s", tc.err, f, tc.want)
		}
	}
}

// The start time tells one instance of a process from the next one that gets
// the same PID, and the credentials must still be the caller's.
func TestStill(t *testing.T) {
	const stat = "10 (a pro) S 1 10 10 0 -1 4194560 100 0 0 0 1 2 0 0 20 0 1 0 4711 1000 100 18446744073709551615 1 1 0 0 0 0 0 0 0 0 0 0 17 0 0 0 0 0 0\n"
	files := func(status string) map[string]string {
		return map[string]string{"/proc/10/stat": stat, "/proc/10/status": status}
	}
	h := host(t, files("Uid:\t1000\t1000\t1000\t1000\n"))
	start, ok := h.Start(10)
	if !ok || start != 4711 {
		t.Fatalf("start = %d, %v", start, ok)
	}
	if !h.Still(10, start, 1000) {
		t.Error("the same instance with the same credentials")
	}
	if h.Still(10, start+1, 1000) {
		t.Error("another instance must not pass")
	}
	if h.Still(11, start, 1000) {
		t.Error("a process that is gone must not pass")
	}
	if host(t, files("Uid:\t1000\t0\t0\t0\n")).Still(10, start, 1000) {
		t.Error("a process that execs a set-uid program must not pass")
	}
	if _, ok := host(t, map[string]string{"/proc/10/stat": "10 (a pro) S 1\n"}).Start(10); ok {
		t.Error("a truncated stat has no start time")
	}
}
