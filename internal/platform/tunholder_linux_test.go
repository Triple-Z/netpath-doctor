//go:build linux

package platform

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// fakeProc builds a procfs-like tree:
//
//	1234 (mihomo) holds tun0 on fd 3 and tun1 on fd 4
//	5678 (sing-box) holds tun1 on fd 9
//	9999 has a descriptor on /dev/null whose fdinfo claims tun0 (must be ignored)
func fakeProc(t *testing.T) string {
	t.Helper()
	root := t.TempDir()
	write := func(rel, content string) {
		p := filepath.Join(root, rel)
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatalf("mkdir: %v", err)
		}
		if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
			t.Fatalf("write %s: %v", rel, err)
		}
	}
	link := func(rel, target string) {
		p := filepath.Join(root, rel)
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatalf("mkdir: %v", err)
		}
		if err := os.Symlink(target, p); err != nil {
			t.Fatalf("symlink %s: %v", rel, err)
		}
	}

	write("1234/comm", "mihomo\n")
	link("1234/fd/3", "/dev/net/tun")
	write("1234/fdinfo/3", "pos:\t0\nflags:\t02\nmnt_id:\t15\niff:\ttun0\n")
	link("1234/fd/4", "/dev/net/tun")
	write("1234/fdinfo/4", "pos:\t0\nflags:\t02\nmnt_id:\t15\niff:\ttun1\n")

	write("5678/comm", "sing-box\n")
	link("5678/fd/9", "/dev/net/tun")
	write("5678/fdinfo/9", "pos:\t0\nflags:\t02\niff:\ttun1\n")

	write("9999/comm", "impostor\n")
	link("9999/fd/5", "/dev/null")
	write("9999/fdinfo/5", "pos:\t0\niff:\ttun0\n")

	// Not a PID directory, and a PID directory without a readable fd dir.
	write("self/comm", "self\n")
	if err := os.MkdirAll(filepath.Join(root, "4321"), 0o755); err != nil {
		t.Fatalf("mkdir: %v", err)
	}
	return root
}

func TestTUNHoldersInFindsTheOwner(t *testing.T) {
	root := fakeProc(t)
	holders := tunHoldersIn(context.Background(), root, "tun0")
	if len(holders) != 1 {
		t.Fatalf("holders = %+v, want exactly the mihomo process", holders)
	}
	h := holders[0]
	if h.PID != 1234 {
		t.Errorf("PID = %d, want 1234", h.PID)
	}
	if h.Comm != "mihomo" {
		t.Errorf("Comm = %q, want mihomo", h.Comm)
	}
	if !strings.HasSuffix(h.Source, filepath.Join("1234", "fdinfo", "3")) {
		t.Errorf("Source = %q, want the fdinfo file of fd 3", h.Source)
	}
}

func TestTUNHoldersInIgnoresOtherDescriptors(t *testing.T) {
	root := fakeProc(t)
	// 9999 claims tun0 in its fdinfo but its descriptor is /dev/null: the
	// link target is the filter, the iff line is the match.
	holders := tunHoldersIn(context.Background(), root, "tun0")
	for _, h := range holders {
		if h.PID == 9999 {
			t.Fatalf("a non-TUN descriptor must never become a holder: %+v", holders)
		}
	}
}

func TestTUNHoldersInIsSortedByPID(t *testing.T) {
	root := fakeProc(t)
	holders := tunHoldersIn(context.Background(), root, "tun1")
	if len(holders) != 2 {
		t.Fatalf("holders = %+v, want both tun1 owners", holders)
	}
	if holders[0].PID != 1234 || holders[1].PID != 5678 {
		t.Fatalf("holders are not sorted by PID: %+v", holders)
	}
}

func TestTUNHoldersInDegradesQuietly(t *testing.T) {
	root := fakeProc(t)
	if got := tunHoldersIn(context.Background(), root, "tun9"); got != nil {
		t.Errorf("an interface nobody holds must yield nothing, got %+v", got)
	}
	if got := tunHoldersIn(context.Background(), root, ""); got != nil {
		t.Errorf("an empty interface name must yield nothing, got %+v", got)
	}
	if got := tunHoldersIn(context.Background(), filepath.Join(root, "missing"), "tun0"); got != nil {
		t.Errorf("an unreadable proc root must yield nothing, got %+v", got)
	}

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if got := tunHoldersIn(ctx, root, "tun0"); got != nil {
		t.Errorf("a cancelled scan must stop immediately, got %+v", got)
	}
}

func TestIsTUNDevicePath(t *testing.T) {
	for in, want := range map[string]bool{
		"/dev/net/tun":  true,
		"/dev/tun":      true,
		"/dev/net/tun0": true,
		"/dev/null":     false,
		"/dev/pts/3":    false,
		"socket:[1234]": false,
		"/tmp/tun":      false,
		"":              false,
	} {
		if got := isTUNDevicePath(in); got != want {
			t.Errorf("isTUNDevicePath(%q) = %v, want %v", in, got, want)
		}
	}
}
