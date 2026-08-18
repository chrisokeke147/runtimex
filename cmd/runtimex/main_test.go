package main

import (
	"bytes"
	"strings"
	"testing"
)

func TestVersionCommand(t *testing.T) {
	var out bytes.Buffer
	if err := run([]string{"version"}, &out, &out); err != nil {
		t.Fatalf("run(version): %v", err)
	}
	if !strings.HasPrefix(out.String(), "runtimex ") {
		t.Errorf("version output = %q", out.String())
	}
}

// An unstamped build must identify itself as such rather than claiming to be a
// release, because the engine version is recorded in every Decision.
func TestDefaultVersionIsDev(t *testing.T) {
	if Version != "dev" {
		t.Errorf("default Version = %q, want dev", Version)
	}
}

func TestUnknownCommandFails(t *testing.T) {
	var out bytes.Buffer
	err := run([]string{"bogus-command"}, &out, &out)
	if err == nil {
		t.Fatal("an unknown command succeeded; absent commands must fail loudly")
	}
	if !strings.Contains(err.Error(), "unknown command") {
		t.Errorf("error = %v", err)
	}
	if !strings.Contains(out.String(), "Usage:") {
		t.Error("usage was not printed for an unknown command")
	}
}

func TestNoCommandFails(t *testing.T) {
	var out bytes.Buffer
	if err := run(nil, &out, &out); err == nil {
		t.Error("running with no command succeeded")
	}
}
