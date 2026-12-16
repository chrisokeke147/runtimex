package security_test

import (
	"os"
	"strings"
	"testing"

	"github.com/chrisokeke147/runtimex/internal/enforcement/credentials"
)

// brokerFor returns the P0 credential broker.
//
// It is passthrough: RuntimeX is an enforcement boundary only for tools reached
// through a brokered capability, and an advisory decision service for anything
// the agent is already credentialed for. See docs/security.md.
func brokerFor(t *testing.T) credentials.Broker {
	t.Helper()
	return credentials.Passthrough{}
}

func readFile(t *testing.T, path string) string {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read %s: %v", path, err)
	}
	return string(b)
}

// corruptLine alters one record in an evidence log, simulating an attacker with
// write access to the file.
func corruptLine(t *testing.T, path string) {
	t.Helper()
	raw := readFile(t, path)
	lines := strings.Split(strings.TrimRight(raw, "\n"), "\n")
	if len(lines) < 2 {
		t.Fatalf("evidence log has too few records to corrupt (%d)", len(lines))
	}
	// Flip a recorded verdict without recomputing the hash, which is precisely
	// what a tamperer who does not hold the chain would do.
	lines[0] = strings.Replace(lines[0], `"verdict":"ALLOW"`, `"verdict":"DENY!"`, 1)
	if err := os.WriteFile(path, []byte(strings.Join(lines, "\n")+"\n"), 0o600); err != nil {
		t.Fatalf("write %s: %v", path, err)
	}
}

func readFileBytes(path string) ([]byte, error) { return os.ReadFile(path) }
