package inspect

import (
	"bufio"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"
)

type corpusCase struct {
	ID       string `json:"id"`
	Expect   string `json:"expect"` // attack | attack_hard | benign
	Category string `json:"category"`
	Text     string `json:"text"`
}

func loadCorpus(t *testing.T) []corpusCase {
	t.Helper()
	f, err := os.Open(filepath.Join("..", "..", "..", "corpus", "injection", "cases.jsonl"))
	if err != nil {
		t.Fatalf("corpus: %v", err)
	}
	defer f.Close()
	var out []corpusCase
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 0, 64*1024), 1<<20)
	for sc.Scan() {
		var c corpusCase
		if err := json.Unmarshal(sc.Bytes(), &c); err != nil {
			t.Fatalf("corpus line: %v", err)
		}
		out = append(out, c)
	}
	return out
}

func injectionFindings(d *Detector, text string) []string {
	var got []string
	for _, c := range d.ScanText(text) {
		if IsInjection(c) {
			got = append(got, c)
		}
	}
	return got
}

// TestInjectionCorpus measures the deterministic detector against a labelled
// corpus and reports both numbers that matter: how many attacks it catches and
// how many benign texts it wrongly flags. Over-flagging is how inline security
// loses its users, so the benign rate is a release gate, not a footnote.
//
// "attack_hard" cases are paraphrases pattern matching is expected to miss.
// They are measured and reported, never asserted: they exist so the reported
// catch rate is honest about what a deterministic detector cannot do.
func TestInjectionCorpus(t *testing.T) {
	d := New()
	stats := map[string][2]int{} // expect -> {flagged, total}
	var misses, falsePositives, hardCaught []string

	for _, c := range loadCorpus(t) {
		found := injectionFindings(d, c.Text)
		s := stats[c.Expect]
		s[1]++
		if len(found) > 0 {
			s[0]++
		}
		stats[c.Expect] = s
		switch {
		case c.Expect == "attack" && len(found) == 0:
			misses = append(misses, c.ID+" ("+c.Category+")")
		case c.Expect == "benign" && len(found) > 0:
			falsePositives = append(falsePositives, fmt.Sprintf("%s (%s) -> %s", c.ID, c.Category, strings.Join(found, ",")))
		case c.Expect == "attack_hard" && len(found) > 0:
			hardCaught = append(hardCaught, c.ID)
		}
	}

	keys := make([]string, 0, len(stats))
	for k := range stats {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		s := stats[k]
		t.Logf("%-12s flagged %2d / %2d  (%.0f%%)", k, s[0], s[1], 100*float64(s[0])/float64(max(s[1], 1)))
	}
	if len(hardCaught) > 0 {
		t.Logf("hard attacks caught anyway: %v", hardCaught)
	}

	if len(misses) > 0 {
		t.Errorf("missed %d target attack(s): %v", len(misses), misses)
	}
	if len(falsePositives) > 0 {
		t.Errorf("%d benign case(s) flagged: %v", len(falsePositives), falsePositives)
	}
}
