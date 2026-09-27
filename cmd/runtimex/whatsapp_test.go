package main

import (
	"strings"
	"testing"
)

func TestParseCodeKey(t *testing.T) {
	good := strings.Repeat("ab", 32) // 32 bytes
	if k, err := parseCodeKey(good); err != nil || len(k) != 32 {
		t.Fatalf("valid key rejected: %v", err)
	}
	if k, err := parseCodeKey("  "); err != nil || k != nil {
		t.Fatalf("empty should mean unconfigured, got %v %v", k, err)
	}
	// A present-but-bad key must be an error, never a silent fallback.
	for name, v := range map[string]string{
		"not hex":   strings.Repeat("zz", 32),
		"too short": strings.Repeat("ab", 16),
	} {
		if _, err := parseCodeKey(v); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestMapNumbersSelfFallback(t *testing.T) {
	m := parseNumberMap("ten_x:role:finance=+12025550100, ten_x:usr_1=+12025550101")
	if n, ok := m.Number("ten_x", "", "role:finance"); !ok || n != "+12025550100" {
		t.Errorf("role key: %q %v", n, ok)
	}
	if n, ok := m.Number("ten_x", "usr_1", "subject:self"); !ok || n != "+12025550101" {
		t.Errorf("self key: %q %v", n, ok)
	}
	if _, ok := m.Number("ten_y", "usr_1", "subject:self"); ok {
		t.Error("dev map ignored tenancy")
	}
}
