//go:build linux

package tracer

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/btf"
	"golang.org/x/sys/unix"

	"github.com/Triple-Z/netpath-doctor/internal/ktrace"
)

// Failure is an error the caller can act on.
type Failure struct {
	Reason string // one of ktrace.Reasons
	Text   string
}

func (f *Failure) Error() string { return f.Text }

// initialPIDNamespace is PROC_PID_INIT_INO of include/linux/proc_ns.h.
const initialPIDNamespace = 0xEFFFFFFC

// Host is where the environment is read from; the zero value is this machine.
type Host struct{ Root string }

func (h Host) path(p string) string { return filepath.Join("/", h.Root, p) }

// Check looks for the conditions under which loading cannot work and names
// them. The errors of a failed load are misleading: under lockdown the
// verifier only says that it does not know a helper.
func (h Host) Check() *Failure {
	if b, err := os.ReadFile(h.path("/sys/kernel/security/lockdown")); err == nil && strings.Contains(string(b), "[confidentiality]") {
		return &Failure{ktrace.ReasonLockdown, "kernel lockdown is in confidentiality mode"}
	}
	var st unix.Stat_t
	if err := unix.Stat(h.path("/proc/self/ns/pid"), &st); err == nil && h.Root == "" && st.Ino != initialPIDNamespace {
		return &Failure{ktrace.ReasonPIDNamespace, "not running in the initial PID namespace (container?)"}
	}
	b, err := os.ReadFile(h.path("/proc/self/status"))
	if err != nil {
		return &Failure{ktrace.ReasonLoadFailed, "cannot read /proc/self/status"}
	}
	if caps, err := strconv.ParseUint(statusField(string(b), "CapEff"), 16, 64); err == nil {
		has := func(c int) bool { return caps&(1<<c) != 0 }
		if !has(unix.CAP_SYS_ADMIN) && !(has(unix.CAP_BPF) && has(unix.CAP_PERFMON)) {
			return &Failure{ktrace.ReasonNoPermission, "CAP_BPF and CAP_PERFMON are required"}
		}
	}
	if _, err := os.Stat(h.path("/sys/kernel/btf/vmlinux")); err != nil {
		return &Failure{ktrace.ReasonNoBTF, "/sys/kernel/btf/vmlinux is missing"}
	}
	return nil
}

// Owned splits pids into processes that uid may observe and the number of
// others. Processes that no longer exist are left out of both.
func (h Host) Owned(pids []int, uid int) (own []int, foreign int) {
	for _, pid := range pids {
		b, err := os.ReadFile(h.path(fmt.Sprintf("/proc/%d/status", pid)))
		if err != nil {
			continue
		}
		// Real, effective, saved and filesystem uid: a set-uid program that
		// the caller started is not the caller's to watch.
		ids := strings.Fields(statusField(string(b), "Uid"))
		if uid != 0 && (len(ids) != 4 || slices.ContainsFunc(ids, func(s string) bool { return s != strconv.Itoa(uid) })) {
			foreign++
			continue
		}
		own = append(own, pid)
	}
	return own, foreign
}

// Start returns the start time of a process in clock ticks since boot, field 22
// of /proc/<pid>/stat. It tells one instance from the next process that gets
// the same PID.
func (h Host) Start(pid int) (uint64, bool) {
	b, err := os.ReadFile(h.path(fmt.Sprintf("/proc/%d/stat", pid)))
	if err != nil {
		return 0, false
	}
	// The command name may hold spaces and parentheses: the fields start
	// after the last ')'.
	i := strings.LastIndexByte(string(b), ')')
	if i < 0 {
		return 0, false
	}
	f := strings.Fields(string(b)[i+1:])
	if len(f) < 20 { // state is field 3, so field 22 is the 20th after the name
		return 0, false
	}
	n, err := strconv.ParseUint(f[19], 10, 64)
	if err != nil {
		return 0, false
	}
	return n, true
}

// Still reports whether a process is the instance that was checked when the
// helper started and still has the credentials of uid.
func (h Host) Still(pid int, start uint64, uid int) bool {
	s, ok := h.Start(pid)
	if !ok || s != start {
		return false
	}
	own, _ := h.Owned([]int{pid}, uid)
	return len(own) == 1
}

func statusField(status, name string) string {
	for _, l := range strings.Split(status, "\n") {
		if v, ok := strings.CutPrefix(l, name+":"); ok {
			return strings.TrimSpace(v)
		}
	}
	return ""
}

// Classify turns a load error into a reason. The text is our own: the library
// adds a MEMLOCK hint to every EPERM, which is wrong on supported kernels.
func Classify(err error) *Failure {
	var f *Failure
	var ve *ebpf.VerifierError
	switch {
	case errors.As(err, &f):
		return f
	case errors.Is(err, unix.EPERM):
		return &Failure{ktrace.ReasonNoPermission, "the kernel refused to load the programs (operation not permitted)"}
	case errors.Is(err, ebpf.ErrNotSupported), errors.Is(err, btf.ErrNotFound), errors.Is(err, unix.ENOTSUP):
		return &Failure{ktrace.ReasonKernelUnsupported, "this kernel lacks a tracepoint, type or map the programs need"}
	case errors.As(err, &ve) && strings.Contains(fmt.Sprintf("%+v", ve), "bpf_probe_read_kernel"):
		// The helper exists everywhere we get this far, so it was taken away.
		// Check misses that when securityfs is not mounted.
		return &Failure{ktrace.ReasonLockdown, "the kernel does not let eBPF programs read kernel memory"}
	case errors.As(err, &ve):
		return &Failure{ktrace.ReasonKernelUnsupported, "the verifier of this kernel rejected a program: " + clip(ve.Error())}
	}
	return &Failure{ktrace.ReasonLoadFailed, clip(err.Error())}
}

func clip(s string) string {
	s, _, _ = strings.Cut(s, "\n")
	if len(s) > 200 {
		s = s[:200] + "…"
	}
	return s
}
