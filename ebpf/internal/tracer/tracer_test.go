//go:build linux

package tracer

import (
	"errors"
	"slices"
	"strings"
	"testing"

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
