package main

import (
	"bytes"
	"io"
	"log/slog"
	"path/filepath"
	"strings"
	"testing"

	"github.com/chrisokeke147/runtimex/internal/persistence"
)

func quietLogger() *slog.Logger { return slog.New(slog.NewTextHandler(io.Discard, nil)) }

func TestDBUpstreamsCachesAndRebuildsOnChange(t *testing.T) {
	db, err := persistence.Open(filepath.Join(t.TempDir(), "u.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	r := newDBUpstreams(db, quietLogger())

	if _, ok := r.Upstream("ten_a", "wallet"); ok {
		t.Fatal("resolved an upstream that was never configured")
	}

	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	must(db.UpstreamStore().Put("ten_a", "wallet", persistence.UpstreamConfig{URL: "https://rail-a.example/{operation}"}))
	first, ok := r.Upstream("ten_a", "wallet")
	if !ok {
		t.Fatal("configured upstream did not resolve")
	}
	again, _ := r.Upstream("ten_a", "wallet")
	if first != again {
		t.Error("unchanged config rebuilt the upstream (connections would not be reused)")
	}

	must(db.UpstreamStore().Put("ten_a", "wallet", persistence.UpstreamConfig{URL: "https://rail-b.example/pay"}))
	if changed, _ := r.Upstream("ten_a", "wallet"); changed == first {
		t.Error("a changed config kept serving the old upstream")
	}

	// A row that no longer validates resolves to nothing rather than calling.
	must(db.UpstreamStore().Put("ten_a", "wallet", persistence.UpstreamConfig{URL: "http://rail.example/pay"}))
	if _, ok := r.Upstream("ten_a", "wallet"); ok {
		t.Error("an invalid stored config still resolved")
	}

	// Tenancy: another tenant's identically named tool is separate.
	if _, ok := r.Upstream("ten_b", "wallet"); ok {
		t.Error("an upstream resolved for a tenant that has none")
	}
}

func TestAdminUpstreamSetValidates(t *testing.T) {
	db := filepath.Join(t.TempDir(), "rtx.db")
	var out bytes.Buffer
	if err := cmdAdmin([]string{"upstream", "set", "-db", db, "-tenant", "t", "-tool", "wallet",
		"-url", "https://rail.example/v1/{operation}"}, strings.NewReader(""), &out); err != nil {
		t.Fatalf("valid upstream refused: %v", err)
	}
	if !strings.Contains(out.String(), "no secret is enrolled") {
		t.Errorf("missing enrollment note:\n%s", out.String())
	}

	for name, url := range map[string]string{
		"plain http":         "http://rail.example/pay",
		"credentials in url": "https://u:p@rail.example/pay",
	} {
		out.Reset()
		if err := cmdAdmin([]string{"upstream", "set", "-db", db, "-tenant", "t", "-tool", "wallet", "-url", url},
			strings.NewReader(""), &out); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}
