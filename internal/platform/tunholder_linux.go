//go:build linux

package platform

import (
	"context"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strconv"
	"strings"

	"github.com/Triple-Z/netpath-doctor/internal/parse/linuxparse"
)

// TUNHolders returns every process that holds the named interface through
// /dev/net/tun, sorted by PID.
//
// It is a read-only scan of /proc and it never fails: a process whose
// descriptors cannot be read (another user, a restrictive ptrace policy, a
// container boundary) is simply not reported, which leaves the caller on the
// existing heuristic.
func (l *linuxCollector) TUNHolders(ctx context.Context, iface string) []TUNHolder {
	return tunHoldersIn(ctx, "/proc", iface)
}

// tunHoldersIn is the testable core: it scans an arbitrary procfs root.
func tunHoldersIn(ctx context.Context, procRoot, iface string) []TUNHolder {
	if strings.TrimSpace(iface) == "" {
		return nil
	}
	entries, err := os.ReadDir(procRoot)
	if err != nil {
		return nil
	}
	pids := make([]int, 0, len(entries))
	for _, e := range entries {
		if !e.IsDir() {
			continue
		}
		pid, err := strconv.Atoi(e.Name())
		if err != nil || pid <= 0 {
			continue
		}
		pids = append(pids, pid)
	}
	sort.Ints(pids)

	var out []TUNHolder
	for _, pid := range pids {
		if ctx != nil && ctx.Err() != nil {
			// A bounded scan: give up rather than stall the whole report.
			break
		}
		dir := filepath.Join(procRoot, strconv.Itoa(pid))
		fds, err := os.ReadDir(filepath.Join(dir, "fd"))
		if err != nil {
			continue // not ours, or the process is gone
		}
		for _, fd := range fds {
			target, err := os.Readlink(filepath.Join(dir, "fd", fd.Name()))
			if err != nil || !isTUNDevicePath(target) {
				continue
			}
			info, err := os.ReadFile(filepath.Join(dir, "fdinfo", fd.Name()))
			if err != nil {
				continue
			}
			if linuxparse.ParseFdinfoIff(string(info)) != iface {
				continue
			}
			out = append(out, TUNHolder{
				PID:    pid,
				Comm:   readProcComm(dir),
				Source: filepath.Join(dir, "fdinfo", fd.Name()),
			})
		}
	}
	return out
}

// isTUNDevicePath reports whether a /proc/<pid>/fd symlink target is a TUN
// character device. Reading fdinfo for every descriptor of every process would
// be far too expensive, so the link target is the cheap filter; the `iff:`
// line is still what decides the match.
func isTUNDevicePath(target string) bool {
	if !strings.HasPrefix(target, "/dev/") {
		return false
	}
	return strings.HasPrefix(path.Base(target), "tun")
}

func readProcComm(dir string) string {
	b, err := os.ReadFile(filepath.Join(dir, "comm"))
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(b))
}
