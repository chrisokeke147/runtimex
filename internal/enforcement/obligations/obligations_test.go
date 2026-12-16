package obligations

import (
	"encoding/json"
	"testing"

	"github.com/chrisokeke147/runtimex/internal/core/decision"
)

func encode(t *testing.T, m map[string]any) string {
	t.Helper()
	b, err := json.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func TestApplyRedactsAndCaps(t *testing.T) {
	m, err := Decode([]byte(`{"amount_minor":90000000,"account":{"number":"0123","bank":"x"},"note":"hi"}`))
	if err != nil {
		t.Fatal(err)
	}
	err = Apply(m, []decision.Obligation{
		{Kind: decision.ObligationRedact, Paths: []string{"params.account.number", "params.absent"}},
		{Kind: decision.ObligationConstrainParameter, Path: "params.amount_minor", Max: 50000000},
	})
	if err != nil {
		t.Fatal(err)
	}
	if got, want := encode(t, m), `{"account":{"bank":"x"},"amount_minor":50000000,"note":"hi"}`; got != want {
		t.Fatalf("got %s\nwant %s", got, want)
	}
}

func TestCapLeavesSmallerValuesAlone(t *testing.T) {
	m, _ := Decode([]byte(`{"amount_minor":100}`))
	if err := Cap(m, "params.amount_minor", 500); err != nil {
		t.Fatal(err)
	}
	if encode(t, m) != `{"amount_minor":100}` {
		t.Fatal("a value under the cap was changed")
	}
}

// A constraint that cannot be enforced must stop the action, not be skipped.
func TestUnenforceableObligationsFail(t *testing.T) {
	m, _ := Decode([]byte(`{"amount_minor":"lots"}`))
	for name, obs := range map[string][]decision.Obligation{
		"non-numeric cap": {{Kind: decision.ObligationConstrainParameter, Path: "params.amount_minor", Max: 1}},
		"empty cap path":  {{Kind: decision.ObligationConstrainParameter, Path: "", Max: 1}},
		"approval":        {{Kind: decision.ObligationRequireApproval}},
		"unknown":         {{Kind: "teleport"}},
	} {
		if err := Apply(m, obs); err == nil {
			t.Errorf("%s: applied", name)
		}
	}
}

func TestDecodeRejectsNonObjects(t *testing.T) {
	for _, raw := range []string{`[1,2]`, `"x"`, `{`} {
		if _, err := Decode([]byte(raw)); err == nil {
			t.Errorf("%s decoded as parameters", raw)
		}
	}
	if m, err := Decode(nil); err != nil || len(m) != 0 {
		t.Error("empty input should be an empty object")
	}
}
