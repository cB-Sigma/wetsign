package gate

import (
	"bufio"
	"os"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"testing"
	"time"
)

// The documentation site's "Try it" page (docs/playground/) scores requests in the browser with a copy of
// DefaultScorer, judge and declaredAgent. This test keeps that copy honest: every signal, weight and rule there
// must match the scorer here, which is the source of truth.

const playgroundJS = "../docs/playground/playground.js"

var (
	jsEntry  = regexp.MustCompile(`^\s*([a-z_]+):\s*(\d+),\s*$`)
	jsString = regexp.MustCompile(`^\s*'([^']+)',\s*$`)
)

// playgroundTable returns the lines between "// <name>:begin" and "// <name>:end" in the page's script.
func playgroundTable(t *testing.T, name string) []string {
	t.Helper()
	f, err := os.Open(playgroundJS)
	if err != nil {
		t.Fatalf("open %s: %v", playgroundJS, err)
	}
	defer func() { _ = f.Close() }()
	var lines []string
	in, done := false, false
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		switch {
		case line == "// "+name+":begin":
			in = true
		case line == "// "+name+":end":
			in, done = false, true
		case in:
			lines = append(lines, sc.Text())
		}
	}
	if err := sc.Err(); err != nil {
		t.Fatal(err)
	}
	if !done {
		t.Fatalf("%s: no %q table (// %s:begin ... // %s:end)", playgroundJS, name, name, name)
	}
	return lines
}

// playgroundNumbers reads a table of `name: number,` lines. Anything else in it, other than the object's
// braces and comments, is an error, so that an entry cannot hide in a form this test does not read.
func playgroundNumbers(t *testing.T, name string) map[string]int {
	t.Helper()
	out := map[string]int{}
	for _, line := range playgroundTable(t, name) {
		s := strings.TrimSpace(line)
		if s == "" || strings.HasPrefix(s, "//") || strings.HasSuffix(s, "{") || s == "};" {
			continue
		}
		m := jsEntry.FindStringSubmatch(line)
		if m == nil {
			t.Fatalf("%s: %s: cannot read %q; keep one `name: number,` per line", playgroundJS, name, s)
		}
		if _, dup := out[m[1]]; dup {
			t.Fatalf("%s: %s: %s is listed twice", playgroundJS, name, m[1])
		}
		n, _ := strconv.Atoi(m[2])
		out[m[1]] = n
	}
	return out
}

// weightOf is what DefaultScorer adds for one signal alone, on a page that was used and had its token long enough.
func weightOf(name string) int {
	score, _ := DefaultScorer(Evidence{V: 1, Signals: map[string]bool{name: true}, Counts: map[string]int{"key_downs": 1}}, time.Minute)
	return score
}

func TestPlaygroundScorerMatches(t *testing.T) {
	js := playgroundNumbers(t, "scorer-signals")
	want := map[string]int{}
	for name := range decisive {
		want[name] = weightOf(name)
	}
	for name := range partial {
		want[name] = weightOf(name)
	}
	for name, w := range want {
		got, ok := js[name]
		switch {
		case !ok:
			t.Errorf("signal %s (weight %d in gate/evidence.go) is missing from %s", name, w, playgroundJS)
		case got != w:
			t.Errorf("signal %s: weight %d in %s, %d in gate/evidence.go", name, got, playgroundJS, w)
		}
	}
	for name := range js {
		if _, ok := want[name]; !ok {
			t.Errorf("signal %s is in %s but not in gate/evidence.go", name, playgroundJS)
		}
	}
	if len(js) == 0 {
		t.Fatal("no signals read")
	}
}

func TestPlaygroundRulesMatch(t *testing.T) {
	js := playgroundNumbers(t, "scorer-rules")
	used := map[string]int{"key_downs": 1}
	score := func(e Evidence, age time.Duration) int { s, _ := DefaultScorer(e, age); return s }
	tooFastMs := int(time.Second / time.Millisecond)
	want := map[string]int{
		"unknown_signal":   weightOf("not_a_signal_the_server_knows"),
		"too_fast":         score(Evidence{V: 1, Counts: used}, 0),
		"too_fast_ms":      tooFastMs,
		"no_interaction":   score(Evidence{V: 1}, time.Minute),
		"missing_evidence": 100,
		"declared_agent":   100,
		"threshold":        DefaultThreshold,
	}
	// too_fast_ms is where "too fast" ends: just under it counts, at it does not.
	if score(Evidence{V: 1, Counts: used}, time.Duration(tooFastMs)*time.Millisecond) != 0 ||
		score(Evidence{V: 1, Counts: used}, time.Duration(tooFastMs-1)*time.Millisecond) == 0 {
		t.Fatalf("DefaultScorer's too_fast boundary is no longer %d ms: update this test and %s", tooFastMs, playgroundJS)
	}
	keys := make([]string, 0, len(want))
	for k := range want {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		got, ok := js[k]
		switch {
		case !ok:
			t.Errorf("rule %s (%d) is missing from %s", k, want[k], playgroundJS)
		case got != want[k]:
			t.Errorf("rule %s: %d in %s, %d in gate/evidence.go", k, got, playgroundJS, want[k])
		}
	}
	for k := range js {
		if _, ok := want[k]; !ok {
			t.Errorf("rule %s is in %s but this test does not check it", k, playgroundJS)
		}
	}
}

func TestPlaygroundAgentNamesMatch(t *testing.T) {
	var js []string
	for _, line := range playgroundTable(t, "agent-names") {
		s := strings.TrimSpace(line)
		if s == "" || strings.HasPrefix(s, "//") || strings.HasSuffix(s, "[") || s == "];" {
			continue
		}
		m := jsString.FindStringSubmatch(line)
		if m == nil {
			t.Fatalf("%s: agent-names: cannot read %q; keep one quoted name per line", playgroundJS, s)
		}
		js = append(js, m[1])
	}
	want := append([]string(nil), agentNames...)
	sort.Strings(js)
	sort.Strings(want)
	if strings.Join(js, ",") != strings.Join(want, ",") {
		t.Errorf("agent names differ:\n %s: %v\n gate/evidence.go: %v", playgroundJS, js, want)
	}
}
