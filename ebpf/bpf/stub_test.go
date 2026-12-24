//go:build unix

package bpf

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// The programs are compiled against a fake kernel made of host memory and
// driven through the timings that decide whether a packet is attributed to a
// connection: a socket that is closed but still readable, a socket whose
// memory cannot be read, and a reader that looks the addresses up while an
// ambiguity is being published. The scenarios are deterministic, so a
// regression shows up here and not only in a kernel that happens to lose an
// event.
func TestStubScenarios(t *testing.T) {
	cc := ""
	for _, candidate := range []string{os.Getenv("CC"), "cc", "clang", "gcc"} {
		if candidate == "" {
			continue
		}
		if _, err := exec.LookPath(candidate); err == nil {
			cc = candidate
			break
		}
	}
	if cc == "" {
		t.Skip("no C compiler")
	}
	out := filepath.Join(t.TempDir(), "harness")
	build := exec.Command(cc, "-std=gnu11", "-O1", "-w", "-I", "stub", "-o", out, "stub/harness.c")
	if b, err := build.CombinedOutput(); err != nil {
		t.Fatalf("building the harness: %v\n%s", err, b)
	}
	b, err := exec.Command(out).CombinedOutput()
	if err != nil {
		t.Fatalf("scenarios: %v\n%s", err, b)
	}
	if !strings.Contains(string(b), "PASS") || strings.Contains(string(b), "FAILED") {
		t.Errorf("scenarios:\n%s", b)
	}
}
