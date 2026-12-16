package main

import (
	"bytes"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/chrisokeke147/runtimex/internal/enforcement/identity"
	"github.com/chrisokeke147/runtimex/internal/enforcement/tools"
	"github.com/chrisokeke147/runtimex/internal/persistence"
)

const walletManifest = `{
  "id": "tl_wallet",
  "name": "wallet",
  "source": "https://rail.example/wallet",
  "description": "Wallet operations.",
  "operations": [
    {"name": "balance",  "description": "Read balance.", "sensitivity": "low",      "reversibility": "reversible"},
    {"name": "withdraw", "description": "Withdraw.",     "sensitivity": "critical", "reversibility": "irreversible"}
  ]
}`

var keyRe = regexp.MustCompile(`rtx_(dp|cp)_[0-9a-f]{64}`)

func admin(t *testing.T, stdin string, args ...string) string {
	t.Helper()
	var out bytes.Buffer
	if err := cmdAdmin(args, strings.NewReader(stdin), &out); err != nil {
		t.Fatalf("admin %v: %v\n%s", args, err, out.String())
	}
	return out.String()
}

// A whole tenant provisioned through admin alone — no seed — is visible to the
// same components the gateway uses.
func TestAdminProvisionsAWorkingTenant(t *testing.T) {
	dir := t.TempDir()
	db := filepath.Join(dir, "rtx.db")
	manifest := filepath.Join(dir, "wallet.json")
	if err := os.WriteFile(manifest, []byte(walletManifest), 0o600); err != nil {
		t.Fatal(err)
	}

	out := admin(t, "", "key", "create", "-db", db, "-tenant", "ten_acme",
		"-agent-name", "payments-agent", "-agent-version", "1.0.0")
	key := keyRe.FindString(out)
	if key == "" || !strings.HasPrefix(key, "rtx_dp_") {
		t.Fatalf("no data-plane key printed:\n%s", out)
	}
	admin(t, "", "subject", "set", "-db", db, "-tenant", "ten_acme", "-id", "usr_1",
		"-type", "user", "-role", "driver", "-contact", "+2348012345678")
	admin(t, "", "tool", "register", "-db", db, "-tenant", "ten_acme", "-manifest", manifest)
	admin(t, "", "grant", "-db", db, "-tenant", "ten_acme", "-agent-name", "payments-agent",
		"-tool", "wallet", "-ops", "balance, withdraw")
	secretOut := admin(t, "s3cr3t-rail-token\n", "secret", "enroll", "-db", db, "-tenant", "ten_acme", "-tool", "wallet")

	if strings.Contains(secretOut, "s3cr3t") {
		t.Fatal("secret enroll echoed the secret")
	}

	d, err := persistence.Open(db)
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	ids := identity.NewDirectoryWithBackend(d.IdentityBackend())

	k, err := ids.Authenticate(key)
	if err != nil {
		t.Fatalf("generated key does not authenticate: %v", err)
	}
	if k.Class != identity.KeyClassDataPlane || k.Tenant != "ten_acme" || k.AgentName != "payments-agent" {
		t.Fatalf("key bound to the wrong identity: %+v", k)
	}
	p := ids.Resolve(k, "usr_1", "")
	if role, ok := p.TrustedSubjectRole(); !ok || role != "driver" {
		t.Fatalf("subject role not vouched for: %q %v", role, ok)
	}
	if n, ok := ids.Contact("ten_acme", "usr_1"); !ok || n != "+2348012345678" {
		t.Fatalf("contact = %q %v", n, ok)
	}

	reg := tools.NewRegistryWithBackend(d.ToolBackend())
	if _, op, err := reg.Resolve(p, "wallet", "withdraw"); err != nil || op.Name != "withdraw" {
		t.Fatalf("granted operation does not resolve: %v", err)
	}
	if got, err := d.SecretStore().Secret("ten_acme", "wallet"); err != nil || got != "s3cr3t-rail-token" {
		t.Fatalf("secret not enrolled intact (err %v)", err)
	}
}

func TestAdminKeysAreUniqueAndClassPrefixed(t *testing.T) {
	db := filepath.Join(t.TempDir(), "rtx.db")
	a := keyRe.FindString(admin(t, "", "key", "create", "-db", db, "-tenant", "t", "-agent-name", "a", "-agent-version", "1"))
	b := keyRe.FindString(admin(t, "", "key", "create", "-db", db, "-tenant", "t", "-agent-name", "a", "-agent-version", "1"))
	c := keyRe.FindString(admin(t, "", "key", "create", "-db", db, "-tenant", "t", "-agent-name", "op", "-agent-version", "1", "-class", "control_plane"))
	if a == "" || a == b {
		t.Fatalf("keys not unique: %q %q", a, b)
	}
	if !strings.HasPrefix(c, "rtx_cp_") {
		t.Fatalf("control-plane key not prefixed: %q", c)
	}
}

func TestAdminRejectsBadInput(t *testing.T) {
	dir := t.TempDir()
	db := filepath.Join(dir, "rtx.db")
	typo := filepath.Join(dir, "typo.json")
	// "sensitivty" is misspelled: the constraint must not be silently dropped.
	_ = os.WriteFile(typo, []byte(`{"id":"x","name":"x","operations":[{"name":"op","sensitivty":"low","reversibility":"reversible"}]}`), 0o600)
	badLevel := filepath.Join(dir, "level.json")
	_ = os.WriteFile(badLevel, []byte(`{"id":"x","name":"x","operations":[{"name":"op","sensitivity":"extreme","reversibility":"reversible"}]}`), 0o600)

	cases := map[string]struct {
		stdin string
		args  []string
	}{
		"missing db":       {"", []string{"subject", "set", "-tenant", "t", "-id", "u", "-type", "user"}},
		"missing tenant":   {"", []string{"key", "create", "-db", db, "-agent-name", "a", "-agent-version", "1"}},
		"bad key class":    {"", []string{"key", "create", "-db", db, "-tenant", "t", "-agent-name", "a", "-agent-version", "1", "-class", "root"}},
		"non-E164 contact": {"", []string{"subject", "set", "-db", db, "-tenant", "t", "-id", "u", "-type", "user", "-contact", "08012345678"}},
		"manifest typo":    {"", []string{"tool", "register", "-db", db, "-tenant", "t", "-manifest", typo}},
		"unknown level":    {"", []string{"tool", "register", "-db", db, "-tenant", "t", "-manifest", badLevel}},
		"empty grant ops":  {"", []string{"grant", "-db", db, "-tenant", "t", "-agent-name", "a", "-tool", "x", "-ops", " , "}},
		"empty secret":     {"\n", []string{"secret", "enroll", "-db", db, "-tenant", "t", "-tool", "x"}},
		"unknown command":  {"", []string{"frobnicate"}},
	}
	for name, c := range cases {
		var out bytes.Buffer
		if err := cmdAdmin(c.args, strings.NewReader(c.stdin), &out); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}
