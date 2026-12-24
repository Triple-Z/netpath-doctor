//go:build linux

package main

import (
	"errors"
	"io"
	"os"
	"strings"
	"testing"

	"github.com/Triple-Z/netpath-doctor/ebpf/internal/tracer"
	"github.com/Triple-Z/netpath-doctor/internal/ktrace"
)

func TestParse(t *testing.T) {
	for args, ok := range map[string]bool{
		"-protocol 1 -mode probe":                      true,
		"-protocol 1 -mode watch -pids 1,2":            true,
		"-protocol 1 -mode watch -pids 1 -limit 90s":   true,
		"-protocol 1":                                  false,
		"-protocol 1 -mode other":                      false,
		"-protocol 1 -mode probe -pids 1":              false, // always the parent
		"-protocol 1 -mode watch":                      false,
		"-protocol 1 -mode watch -pids 0":              false,
		"-protocol 1 -mode watch -pids -5":             false,
		"-protocol 1 -mode watch -pids 1;2":            false,
		"-protocol 1 -mode watch -pids 99999999999":    false,
		"-protocol 1 -mode probe -limit 1h":            false,
		"-protocol 1 -mode probe -limit 0s":            false,
		"-protocol 1 -mode probe extra":                false,
		"-protocol 1 -mode probe -object /tmp/x.o":     false,
		"-protocol 1 -mode watch -pids 1" + many(1100): false,
	} {
		if _, _, err := parse(strings.Fields(args), io.Discard); (err == nil) != ok {
			t.Errorf("%.60q: %v", args, err)
		}
	}
	r, _, err := parse([]string{"-protocol", "1", "-mode", "probe"}, io.Discard)
	if err != nil || len(r.pids) != 1 || r.pids[0] != os.Getppid() {
		t.Errorf("%+v %v", r, err)
	}
	_, _, err = parse([]string{"-protocol", "2", "-mode", "probe"}, io.Discard)
	var f *tracer.Failure
	if !errors.As(err, &f) || f.Reason != ktrace.ReasonVersionMismatch {
		t.Errorf("%v", err)
	}
}

func many(n int) string { return strings.Repeat(",1", n) }
