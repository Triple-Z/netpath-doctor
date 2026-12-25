//go:build linux

package tracer

import (
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/cilium/ebpf"
	"golang.org/x/sys/unix"
)

// What an older kernel cannot provide is left out, everything else stays.
func TestLoadUsable(t *testing.T) {
	groups := [][]hook{{stateHook}, {dropHook}, {xmitHook, receiveHook}}
	for _, tc := range []struct {
		name    string
		broken  []string
		err     error
		want    string // programs of the last load
		missing bool
		fails   bool
		calls   int
	}{
		{"all work", nil, nil, "npd_state npd_drop npd_xmit npd_receive", false, false, 1},
		{"no drop reasons", []string{"npd_drop"}, unix.EINVAL, "npd_state npd_xmit npd_receive", true, false, 4},
		{"no device hook", []string{"npd_receive"}, unix.EINVAL, "npd_state npd_drop", true, false, 4},
		{"only the state", []string{"npd_drop", "npd_xmit"}, unix.EINVAL, "npd_state", true, false, 4},
		{"verifier rejects an optional hook", []string{"npd_drop"}, verifierError(unix.EACCES), "npd_state npd_xmit npd_receive", true, false, 4},
		{"not even the state", []string{"npd_state"}, unix.EINVAL, "npd_state", true, true, 4},
		{"no permission", []string{"npd_state"}, unix.EPERM, "npd_state npd_drop npd_xmit npd_receive", false, true, 1},
	} {
		var last string
		calls := 0
		missing, err := loadUsable(groups, func(g [][]hook) error {
			calls++
			var names []string
			for _, h := range slices.Concat(g...) {
				names = append(names, h.program)
			}
			last = strings.Join(names, " ")
			for _, b := range tc.broken {
				if slices.Contains(names, b) {
					return tc.err
				}
			}
			return nil
		})
		if last != tc.want || (missing != nil) != tc.missing || (err != nil) != tc.fails || calls != tc.calls {
			t.Errorf("%s: last=%q missing=%v err=%v calls=%d", tc.name, last, missing, err, calls)
		}
		if tc.fails && !errors.Is(err, tc.err) {
			t.Errorf("%s: %v", tc.name, err)
		}
	}
}

// verifierError is what cilium/ebpf returns when the verifier rejects a
// program: the error of the load, wrapped together with the verifier log.
func verifierError(errno error) error {
	return &ebpf.VerifierError{Cause: errno, Log: []string{"R3 type=scalar expected=fp"}}
}

// A program the verifier rejected says nothing about the other programs, even
// when the load failed with the errno of a missing capability.
func TestPermanent(t *testing.T) {
	for _, tc := range []struct {
		name string
		err  error
		want bool
	}{
		{"not permitted", unix.EPERM, true},
		{"access denied", unix.EACCES, true},
		{"wrapped", fmt.Errorf("load program: %w", unix.EPERM), true},
		{"verifier, access denied", verifierError(unix.EACCES), false},
		{"verifier, not permitted", verifierError(unix.EPERM), false},
		{"invalid argument", unix.EINVAL, false},
	} {
		if got := permanent(tc.err); got != tc.want {
			t.Errorf("%s: %v", tc.name, got)
		}
	}
}
