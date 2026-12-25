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

// The supplementary scenarios of the harness, run as the programs really run
// them, and then carried through the whole pipeline: events -> report ->
// findings -> text and JSON. They check that the final output shows neither a
// wrong attribution nor a claim that the trace does not support.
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
	connsCommitted := filepath.Join(dir, "conns-committed.json")
	run := exec.Command(out)
	run.Env = append(os.Environ(),
		"NPD_EVENTS_RECORD_FULL="+recordFull,
		"NPD_EVENTS_CONNS_DELETE="+connsDelete,
		"NPD_EVENTS_CONNS_COMMITTED="+connsCommitted)
	if b, err := run.CombinedOutput(); err != nil {
		t.Fatalf("running the harness: %v\n%s", err, b)
	}

	// Two connections claim the addresses while the record of that is full
	// and an entry is being removed: no connection may show an answer as its
	// own.
	t.Run("attribution after an unrecorded ambiguity", func(t *testing.T) {
		r, kt := pipeline(t, recordFull)
		text := render.Render(r, diagnose.Attribution{}, render.Options{Lang: i18n.LangEN})
		jsonText := mustJSON(t, r)
		t.Logf("flows: %+v", kt.Flows)
		t.Logf("text:\n%s", text)
		for _, f := range kt.Flows {
			if f.ReplySeen && !f.Ambiguous {
				t.Errorf("connection %d shows an answer as its own although these addresses were claimed twice (reply_seen=%v, ambiguous=%v)",
					f.ID, f.ReplySeen, f.Ambiguous)
			}
		}
		if strings.Contains(text, "reply via") {
			t.Errorf("the text attributes an answer to a connection whose addresses were claimed twice:\n%s", text)
		}
		if strings.Contains(jsonText, `"reply_seen": true`) {
			t.Errorf("the JSON attributes an answer to a connection whose addresses were claimed twice:\n%s", jsonText)
		}
	})

	// A newer connection starts while an older entry is being removed, before
	// that removal is committed: it keeps its entry and is followed.
	t.Run("connection that starts during a removal", func(t *testing.T) {
		r, kt := pipeline(t, connsDelete)
		text := render.Render(r, diagnose.Attribution{}, render.Options{Lang: i18n.LangEN})
		t.Logf("flows: %+v", kt.Flows)
		t.Logf("text:\n%s", text)
		last := kt.Flows[len(kt.Flows)-1]
		if last.SynSent == 0 || strings.Contains(text, "no SYN reached") {
			t.Errorf("connection %d was not followed:\n%s", last.ID, text)
		}
	})

	// The same after the removal was committed: the connection is not
	// followed, and nothing may be concluded from that.
	t.Run("connection that starts after a removal", func(t *testing.T) {
		r, kt := pipeline(t, connsCommitted)
		text := render.Render(r, diagnose.Attribution{}, render.Options{Lang: i18n.LangEN})
		t.Logf("flows: %+v", kt.Flows)
		t.Logf("text:\n%s", text)
		if kt.LostEvents == 0 {
			t.Errorf("the trace does not say that something was lost: %+v", kt)
		}
		if strings.Contains(text, "no SYN reached") {
			t.Errorf("the text claims that no SYN reached an interface although the trace is incomplete:\n%s", text)
		}
		for _, f := range r.Findings {
			if f.Code == "KTRACE_SYN_NO_REPLY" {
				t.Errorf("a conclusion from absence although the trace is incomplete: %+v", f)
			}
		}
	})
}

type dumped struct {
	Lost   int64          `json:"lost"`
	Events []ktrace.Event `json:"events"`
}

// pipeline turns the events of a scenario into the report the tool would
// print: probe mode, the interfaces of the double resolved to eth0.
func pipeline(t *testing.T, path string) (*model.Report, *model.KernelTrace) {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("events of the scenario: %v", err)
	}
	var d dumped
	if err := json.Unmarshal(b, &d); err != nil {
		t.Fatalf("events of the scenario: %v\n%s", err, b)
	}
	if len(d.Events) == 0 {
		t.Fatal("the scenario emitted no event")
	}
	seen := map[uint64]bool{}
	var attempts []ktrace.Attempt
	end := int64(0)
	for _, e := range d.Events {
		if e.Cookie != 0 && !seen[e.Cookie] {
			seen[e.Cookie] = true
			attempts = append(attempts, ktrace.Attempt{Cookie: e.Cookie, Mode: "direct", Requested: "198.51.100.2:443"})
		}
		if e.TS > end {
			end = e.TS
		}
	}
	c := ktrace.Capture{Features: ktrace.Features, Events: d.Events, Lost: d.Lost,
		End: end + int64(1e9), WindowMs: 8000}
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
