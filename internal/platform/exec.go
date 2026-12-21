package platform

import (
	"context"
	"os/exec"
	"strings"
	"time"
)

// defaultCmdTimeout bounds every external command we run. NetPath-Doctor is a
// diagnostic tool: a hung `route`/`lsof` must never hang the report.
const defaultCmdTimeout = 5 * time.Second

// run executes a command read-only and returns its combined stdout. stderr is
// folded into the error message so parsers never see it.
func run(ctx context.Context, timeout time.Duration, name string, args ...string) (string, error) {
	if timeout <= 0 {
		timeout = defaultCmdTimeout
	}
	cctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	cmd := exec.CommandContext(cctx, name, args...)
	out, err := cmd.Output()
	if err != nil {
		if ee, ok := err.(*exec.ExitError); ok {
			return string(out), &CmdError{
				Cmd:    name + " " + strings.Join(args, " "),
				Stderr: strings.TrimSpace(string(ee.Stderr)),
				Err:    err,
			}
		}
		return string(out), &CmdError{Cmd: name + " " + strings.Join(args, " "), Err: err}
	}
	return string(out), nil
}

// CmdError carries the failing command and its stderr.
type CmdError struct {
	Cmd    string
	Stderr string
	Err    error
}

func (e *CmdError) Error() string {
	msg := e.Cmd + ": " + e.Err.Error()
	if e.Stderr != "" {
		msg += " (" + firstLine(e.Stderr) + ")"
	}
	return msg
}

func (e *CmdError) Unwrap() error { return e.Err }

func firstLine(s string) string {
	if i := strings.IndexByte(s, '\n'); i >= 0 {
		return s[:i]
	}
	return s
}

// have reports whether an executable is on PATH.
func have(name string) bool {
	_, err := exec.LookPath(name)
	return err == nil
}
