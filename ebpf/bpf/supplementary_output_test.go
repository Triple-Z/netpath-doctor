//go:build unix

package bpf

import (
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Triple-Z/netpath-doctor/internal/diagnose"
	"github.com/Triple-Z/netpath-doctor/internal/i18n"
	"github.com/Triple-Z/netpath-doctor/internal/ktrace"
	"github.com/Triple-Z/netpath-doctor/internal/model"
	"github.com/Triple-Z/netpath-doctor/internal/render"
)

// The two supplementary scenarios of the harness, run as the programs really
// run them, and then carried through the whole pipeline: events -> report ->
// findings -> text and JSON. They check that the final output shows neither a
// wrong attribution nor a claim that the trace does not support.
//
// The scenarios themselves assert the wanted behaviour and fail on the merged
// version; this test records what the final output then says.
func TestSupplementaryFinalOutput(t *testing.T) {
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
	dir := t.TempDir()
	out := filepath.Join(dir, "harness")
	build := exec.Command(cc, "-std=gnu11", "-O1", "-w", "-I", "stub", "-o", out, "stub/harness.c")
	if b, err := build.CombinedOutput(); err != nil {
		t.Fatalf("building the harness: %v\n%s", err, b)
	}
	recordFull := filepath.Join(dir, "record-full.json")
	connsDelete := filepath.Join(dir, "conns-delete.json")
	run := exec.Command(out)
	run.Env = append(os.Environ(),
		"NPD_EVENTS_RECORD_FULL="+recordFull,
		"NPD_EVENTS_CONNS_DELETE="+connsDelete)
	// The harness exits non-zero as long as the two supplementary scenarios
	// fail; that is what this test is about, so the exit code is not checked.
	if b, err := run.CombinedOutput(); err != nil && !strings.Contains(string(b), "FAILED") {
		t.Fatalf("running the harness: %v\n%s", err, b)
	}

	// Two connections claim the addresses, the record of that could not be
	// written and the entry of the index could not be marked, and a third one
	// gets them alone: its answer must not be shown as a fact of its own.
	t.Run("attribution after an unrecorded ambiguity", func(t *testing.T) {
		r, kt := pipeline(t, recordFull)
		last := kt.Flows[len(kt.Flows)-1]
		text := render.Render(r, diagnose.Attribution{}, render.Options{Lang: i18n.LangEN})
		jsonText := mustJSON(t, r)
		t.Logf("flows: %+v", kt.Flows)
		t.Logf("text:\n%s", text)
		if last.ReplySeen && !last.Ambiguous {
			t.Errorf("connection %d shows an answer as its own although two other connections claim its addresses (reply_seen=%v, ambiguous=%v)",
				last.ID, last.ReplySeen, last.Ambiguous)
		}
		if strings.Contains(text, "reply via") && !last.Ambiguous {
			t.Errorf("the text attributes an answer to a connection whose addresses are claimed twice:\n%s", text)
		}
		if strings.Contains(jsonText, `"reply_seen": true`) && strings.Contains(jsonText, `"ambiguous": false`) {
			t.Errorf("the JSON attributes an answer to a connection whose addresses are claimed twice:\n%s", jsonText)
		}
	})

	// A cleanup removed the entry of the connection table by key while a new
	// connection registered on the same socket: that connection is not
	// followed at all, and the text then claims that no SYN left.
	t.Run("absence after a lost connection", func(t *testing.T) {
		r, kt := pipeline(t, connsDelete)
		text := render.Render(r, diagnose.Attribution{}, render.Options{Lang: i18n.LangEN})
		t.Logf("flows: %+v", kt.Flows)
		t.Logf("text:\n%s", text)
		lost := kt.Flows[len(kt.Flows)-1]
		if lost.SynSent == 0 && lost.Scope == ktrace.ModeProbe && strings.Contains(text, "no SYN reached") {
			t.Errorf("the text claims that no SYN reached an interface for connection %d, which was not followed at all:\n%s",
				lost.ID, text)
		}
	})
}

// pipeline turns the events of a scenario into the report the tool would
// print: probe mode, the interfaces of the double resolved to eth0.
func pipeline(t *testing.T, path string) (*model.Report, *model.KernelTrace) {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("events of the scenario: %v", err)
	}
	var events []ktrace.Event
	if err := json.Unmarshal(b, &events); err != nil {
		t.Fatalf("events of the scenario: %v\n%s", err, b)
	}
	if len(events) == 0 {
		t.Fatal("the scenario emitted no event")
	}
	seen := map[uint64]bool{}
	var attempts []ktrace.Attempt
	end := int64(0)
	for _, e := range events {
		if e.Cookie != 0 && !seen[e.Cookie] {
			seen[e.Cookie] = true
			attempts = append(attempts, ktrace.Attempt{Cookie: e.Cookie, Mode: "direct", Requested: "198.51.100.2:443"})
		}
		if e.TS > end {
			end = e.TS
		}
	}
	c := ktrace.Capture{Features: ktrace.Features, Events: events, End: end + int64(1e9), WindowMs: 8000}
	kt := ktrace.Report(c, attempts, func(int) string { return "eth0" })
	r := &model.Report{Mode: "target", Lang: string(i18n.LangEN), KernelTrace: kt}
	r.Findings, r.Verdict = diagnose.Analyze(diagnose.Input{Report: r, Lang: i18n.LangEN})
	return r, kt
}

func mustJSON(t *testing.T, r *model.Report) string {
	t.Helper()
	b, err := render.JSON(r, nil)
	if err != nil {
		t.Fatalf("JSON: %v", err)
	}
	return string(b)
}
