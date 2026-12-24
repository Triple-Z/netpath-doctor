//go:build linux

package cli

import (
	"bytes"
	"context"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"
	"unsafe"

	"github.com/Triple-Z/netpath-doctor/internal/diagnose"
	"github.com/Triple-Z/netpath-doctor/internal/i18n"
	"github.com/Triple-Z/netpath-doctor/internal/platform"
)

// The two Linux-only signals of v0.1.2 are verified on a real kernel by this
// file. It is deliberately self-contained — it drives a privileged helper
// through passwordless sudo — so that no CI workflow change is needed: the
// verification runs inside the ordinary `go test ./...` job of ubuntu-latest.
//
// Nothing here runs on a developer machine unless it is asked for: the driver
// only starts on GitHub Actions or with NETPATH_DOCTOR_LIVE=1. The tool itself
// stays read-only; the TUN device below exists only for the duration of the
// test and disappears with the descriptor that owns it.

const (
	liveEnv       = "NETPATH_DOCTOR_LIVE"
	rootHelperEnv = "NETPATH_DOCTOR_LIVE_ROOT_HELPER"
	holderEnv     = "NETPATH_DOCTOR_LIVE_TUN_HOLDER"
	holderNameEnv = "NETPATH_DOCTOR_LIVE_TUN_NAME"

	tunDevice = "/dev/net/tun"
	tunName   = "tunnpd0"

	// TUNSETIFF is _IOW('T', 202, int) and IFF_TUN / IFF_NO_PI come from
	// <linux/if_tun.h>. The ioctl encoding is the generic one, which is what
	// amd64 and arm64 use.
	tunSetIFF = 0x400454ca
	iffTUN    = 0x0001
	iffNoPI   = 0x1000
)

// liveEnabled reports whether the privileged verification should run here.
func liveEnabled() bool {
	return os.Getenv(liveEnv) == "1" || os.Getenv("GITHUB_ACTIONS") != ""
}

// selfArgs re-runs this test binary with exactly one test selected. -test.v is
// what lets the driver tell "verified" apart from "skipped".
func selfArgs(runPattern string) []string {
	return []string{"-test.run", runPattern, "-test.v", "-test.timeout", "10m"}
}

// TestTUNHolderChild is not a test of this package: it is the child process
// that opens /dev/net/tun and holds the descriptor for the owner to find. It
// exits as soon as its stdin is closed, which destroys the device again.
func TestTUNHolderChild(t *testing.T) {
	if os.Getenv(holderEnv) != "1" {
		t.Skip("only the holder child runs this")
	}
	fd, err := openTUN(os.Getenv(holderNameEnv))
	if err != nil {
		fmt.Fprintf(os.Stderr, "tun holder: %v\n", err)
		os.Exit(3)
	}
	defer syscall.Close(fd)
	_, _ = io.Copy(io.Discard, os.Stdin)
}

// openTUN creates a TUN device and returns the descriptor that owns it.
//
// struct ifreq is a 16-byte name followed by a union whose first member is the
// flags; the buffer is filled by offset so no compiler padding can move it.
func openTUN(name string) (int, error) {
	if err := ensureTUNDevice(); err != nil {
		return -1, err
	}
	fd, err := syscall.Open(tunDevice, syscall.O_RDWR|syscall.O_CLOEXEC, 0)
	if err != nil {
		return -1, err
	}
	ifr := make([]byte, 40)
	copy(ifr, name)
	binary.NativeEndian.PutUint16(ifr[16:], uint16(iffTUN|iffNoPI))
	if _, _, errno := syscall.Syscall(syscall.SYS_IOCTL, uintptr(fd), uintptr(tunSetIFF), uintptr(unsafe.Pointer(&ifr[0]))); errno != 0 {
		_ = syscall.Close(fd)
		return -1, fmt.Errorf("TUNSETIFF %s: %w", name, errno)
	}
	return fd, nil
}

// ensureTUNDevice creates /dev/net/tun (character device 10, 200) when the
// image does not ship it. It needs root and only ever runs inside the
// privileged helper or the holder child, both of which are test scaffolding.
func ensureTUNDevice() error {
	if _, err := os.Stat(tunDevice); err == nil {
		return nil
	}
	if err := os.MkdirAll("/dev/net", 0o755); err != nil {
		return err
	}
	return syscall.Mknod(tunDevice, syscall.S_IFCHR|0o600, (10<<8)|200)
}

// startTUNHolder launches the holder child (as root when asRoot is set) and
// returns its PID plus a stop function.
func startTUNHolder(t *testing.T, name string, asRoot bool) (pid int, stop func()) {
	t.Helper()
	exe, err := os.Executable()
	if err != nil {
		t.Fatalf("executable: %v", err)
	}
	var cmd *exec.Cmd
	if asRoot {
		if _, err := exec.LookPath("sudo"); err != nil {
			t.Fatalf("sudo is required to start a root holder: %v", err)
		}
		args := append([]string{"-n", "env",
			liveEnv + "=1", holderEnv + "=1", holderNameEnv + "=" + name, exe}, selfArgs("^TestTUNHolderChild$")...)
		cmd = exec.Command("sudo", args...)
	} else {
		cmd = exec.Command(exe, selfArgs("^TestTUNHolderChild$")...)
		cmd.Env = append(os.Environ(), liveEnv+"=1", holderEnv+"=1", holderNameEnv+"="+name)
	}
	stdinRead, stdinWrite, err := os.Pipe()
	if err != nil {
		t.Fatalf("pipe: %v", err)
	}
	var stderr bytes.Buffer
	cmd.Stdin, cmd.Stderr = stdinRead, &stderr
	if err := cmd.Start(); err != nil {
		_ = stdinRead.Close()
		_ = stdinWrite.Close()
		t.Fatalf("start holder: %v", err)
	}
	_ = stdinRead.Close() // the child owns the read end now

	return cmd.Process.Pid, func() {
		_ = stdinWrite.Close() // EOF ends the holder and destroys the device
		done := make(chan error, 1)
		go func() { done <- cmd.Wait() }()
		select {
		case <-done:
		case <-time.After(5 * time.Second):
			_ = cmd.Process.Kill()
			<-done
		}
		if t.Failed() && stderr.Len() > 0 {
			t.Logf("holder stderr: %s", stderr.String())
		}
	}
}

func waitForHolder(t *testing.T, src tunHolderCollector, name string, pid int, timeout time.Duration) platform.TUNHolder {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for {
		for _, h := range src.TUNHolders(context.Background(), name) {
			if h.PID == pid {
				return h
			}
		}
		if time.Now().After(deadline) {
			t.Fatalf("no fdinfo evidence for %s held by pid %d within %s", name, pid, timeout)
		}
		time.Sleep(100 * time.Millisecond)
	}
}

func waitForInterface(t *testing.T, name string, timeout time.Duration) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if _, err := os.Stat(filepath.Join("/sys/class/net", name)); err == nil {
			return
		}
		time.Sleep(100 * time.Millisecond)
	}
	t.Fatalf("interface %s never appeared", name)
}

// holderSource asserts that the live collector really is the Linux one.
func holderSource(t *testing.T, col platform.Collector) tunHolderCollector {
	t.Helper()
	src, ok := col.(tunHolderCollector)
	if !ok {
		t.Fatalf("%T does not expose TUNHolders", col)
	}
	return src
}

// TestLinuxTUNOwnershipRootHelper is the privileged half of the acceptance test
// of feature 1: a TUN device held by a known process must be attributed to
// that process with high confidence, and the basis must name where the evidence
// came from. It only ever runs when the unprivileged driver below asks for it.
func TestLinuxTUNOwnershipRootHelper(t *testing.T) {
	if os.Getenv(rootHelperEnv) != "1" {
		t.Skip("only the privileged helper runs this")
	}
	if os.Geteuid() != 0 {
		t.Fatal("the helper must run as root")
	}

	pid, stop := startTUNHolder(t, tunName, false)
	defer stop()

	col := platform.New()
	ctx := context.Background()
	holder := waitForHolder(t, holderSource(t, col), tunName, pid, 15*time.Second)
	if holder.Comm == "" {
		t.Error("the holder process name must be recorded")
	}
	if !strings.Contains(holder.Source, "fdinfo") {
		t.Errorf("Source = %q, want the fdinfo file", holder.Source)
	}
	t.Logf("evidence: pid=%d comm=%s source=%s", holder.PID, holder.Comm, holder.Source)

	iface, err := col.Interface(ctx, tunName)
	if err != nil {
		t.Fatalf("the collector must see the device: %v", err)
	}

	// The real wiring, not just the diagnose helper.
	picked := pickTUNHolder(ctx, col, nil, iface)
	if picked == nil || picked.PID != pid {
		t.Fatalf("pickTUNHolder = %+v, want the holder pid %d", picked, pid)
	}

	attr := diagnose.AttributeInterfaceWithHolder(i18n.LangEN, iface, nil, nil, nil, picked)
	if attr.Confidence != "high" {
		t.Errorf("Confidence = %q, want high", attr.Confidence)
	}
	if attr.Evidence != diagnose.EvidenceProcFDInfo {
		t.Errorf("Evidence = %q, want %q", attr.Evidence, diagnose.EvidenceProcFDInfo)
	}
	if attr.PID != pid {
		t.Errorf("PID = %d, want %d", attr.PID, pid)
	}
	if !strings.Contains(attr.Basis, "fdinfo") || !strings.Contains(attr.Basis, tunName) {
		t.Errorf("Basis = %q, want it to name the source and the interface", attr.Basis)
	}

	// Without the evidence the same interface must stay a heuristic.
	heuristic := diagnose.AttributeInterfaceWithHolder(i18n.LangEN, iface, nil, nil, nil, nil)
	if heuristic.Evidence != diagnose.EvidenceHeuristic {
		t.Errorf("Evidence = %q, want %q", heuristic.Evidence, diagnose.EvidenceHeuristic)
	}
}

// TestLinuxTUNOwnershipLive drives both halves from an unprivileged process: the
// privileged helper above proves the ownership is kernel evidence, and the scan
// performed here — against a device whose descriptor belongs to root — proves
// the tool degrades to the heuristic instead of failing.
func TestLinuxTUNOwnershipLive(t *testing.T) {
	if !liveEnabled() {
		t.Skip("set " + liveEnv + "=1 (or run on GitHub Actions) to verify on a real kernel")
	}
	if os.Geteuid() == 0 {
		t.Skip("this test drives the privileged helper through sudo; run it unprivileged")
	}
	if _, err := exec.LookPath("sudo"); err != nil {
		if os.Getenv("GITHUB_ACTIONS") != "" {
			t.Fatalf("sudo is required in CI: %v", err)
		}
		t.Skip("sudo is required")
	}

	exe, err := os.Executable()
	if err != nil {
		t.Fatalf("executable: %v", err)
	}
	args := append([]string{"-n", "env", liveEnv + "=1", rootHelperEnv + "=1", exe},
		selfArgs("^TestLinuxTUNOwnershipRootHelper$")...)
	cmd := exec.Command("sudo", args...)
	var out bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &out
	cmd.Stdin = strings.NewReader("")
	if err := cmd.Run(); err != nil {
		t.Fatalf("privileged helper failed: %v\n%s", err, out.String())
	}
	if !strings.Contains(out.String(), "--- PASS: TestLinuxTUNOwnershipRootHelper") {
		t.Fatalf("the privileged helper did not verify the ownership:\n%s", out.String())
	}

	_, stop := startTUNHolder(t, tunName, true)
	defer stop()
	waitForInterface(t, tunName, 15*time.Second)

	col := platform.New()
	ctx := context.Background()
	if holders := holderSource(t, col).TUNHolders(ctx, tunName); len(holders) != 0 {
		t.Fatalf("an unprivileged scan must not see a root-owned TUN descriptor: %+v", holders)
	}
	iface, err := col.Interface(ctx, tunName)
	if err != nil {
		t.Fatalf("the collector must still see the device: %v", err)
	}
	if got := pickTUNHolder(ctx, col, nil, iface); got != nil {
		t.Fatalf("pickTUNHolder must degrade to nil, got %+v", got)
	}
	attr := diagnose.AttributeInterfaceWithHolder(i18n.LangEN, iface, nil, nil, nil, nil)
	if attr.Evidence != diagnose.EvidenceHeuristic {
		t.Fatalf("Evidence = %q, want %q", attr.Evidence, diagnose.EvidenceHeuristic)
	}
}

// A real Linux report, in both output formats, must not carry the runner's
// identity once --redact is on — and the unredacted run proves the check is not
// vacuous.
func TestLinuxRedactedOutputCarriesNoIdentity(t *testing.T) {
	ip := primaryIPv4(t)
	if ip == "" {
		t.Skip("no non-loopback IPv4 address to trace")
	}
	l, err := net.Listen("tcp", net.JoinHostPort(ip, "0"))
	if err != nil {
		t.Fatalf("listen on %s: %v", ip, err)
	}
	defer l.Close()
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			_ = c.Close()
		}
	}()
	target := net.JoinHostPort(ip, strconv.Itoa(l.Addr().(*net.TCPAddr).Port))

	var rawOut, rawErr bytes.Buffer
	if code := Run([]string{"--json", "--no-color", "--lang", "en", target}, &rawOut, &rawErr); code != 0 {
		t.Fatalf("unredacted run failed (%d): %s", code, rawErr.String())
	}
	if !strings.Contains(rawOut.String(), ip) {
		t.Fatalf("the unredacted report does not mention %s, so this test would prove nothing:\n%s", ip, rawOut.String())
	}

	var leaks []string
	if host, err := os.Hostname(); err == nil && len(host) >= 4 {
		leaks = append(leaks, host)
	}
	if u, err := user.Current(); err == nil && len(u.Username) >= 4 {
		leaks = append(leaks, u.Username)
	}
	leaks = append(leaks, ip)

	for _, tc := range []struct {
		name string
		args []string
	}{
		{"json", []string{"--json", "--redact", "--no-color", "--lang", "en", target}},
		{"text", []string{"--redact", "--no-color", "--lang", "en", target}},
	} {
		var out, errb bytes.Buffer
		if code := Run(tc.args, &out, &errb); code != 0 {
			t.Fatalf("%s: redacted run failed (%d): %s", tc.name, code, errb.String())
		}
		text := out.String() + errb.String()
		if strings.TrimSpace(text) == "" {
			t.Fatalf("%s: empty report", tc.name)
		}
		for _, leak := range leaks {
			if strings.Contains(text, leak) {
				t.Errorf("%s: --redact output leaks %q", tc.name, leak)
			}
		}
	}
}

func primaryIPv4(t *testing.T) string {
	t.Helper()
	addrs, err := net.InterfaceAddrs()
	if err != nil {
		t.Fatalf("interface addrs: %v", err)
	}
	for _, a := range addrs {
		n, ok := a.(*net.IPNet)
		if !ok || n.IP.IsLoopback() || n.IP.To4() == nil {
			continue
		}
		return n.IP.String()
	}
	return ""
}
