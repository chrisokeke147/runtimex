package main

import (
	"bytes"
	"path/filepath"
	"strings"
	"testing"
)

func TestDashboardRefusesRemoteWithoutTLS(t *testing.T) {
	db := filepath.Join(t.TempDir(), "rtx.db")
	var out bytes.Buffer
	err := cmdDashboard([]string{"-db", db, "-addr", "0.0.0.0:18081"}, &out)
	if err == nil || !strings.Contains(err.Error(), "without TLS") {
		t.Fatalf("err = %v, want a refusal to serve remotely without TLS", err)
	}
	if err := cmdDashboard([]string{"-db", db, "-tls-cert", "c.pem"}, &out); err == nil {
		t.Error("a certificate without a key was accepted")
	}
}

func TestLoopbackAddr(t *testing.T) {
	for addr, want := range map[string]bool{
		"127.0.0.1:8081": true, "localhost:8081": true, "[::1]:8081": true,
		"0.0.0.0:8081": false, ":8081": false, "10.0.0.5:8081": false, "bogus": false,
	} {
		if got := loopbackAddr(addr); got != want {
			t.Errorf("loopbackAddr(%q) = %v, want %v", addr, got, want)
		}
	}
}
