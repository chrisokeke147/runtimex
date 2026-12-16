package main

import (
	"bytes"
	"database/sql"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/chrisokeke147/runtimex/internal/enforcement/identity"
	"github.com/chrisokeke147/runtimex/internal/enforcement/tools"
	"github.com/chrisokeke147/runtimex/internal/persistence"

	_ "modernc.org/sqlite"
)

var digestRe = regexp.MustCompile(`(?m)^([0-9a-f]{12}) `)

// provisioned builds a tenant through admin and returns the db path and key.
func provisioned(t *testing.T) (string, string) {
	t.Helper()
	dir := t.TempDir()
	db := filepath.Join(dir, "rtx.db")
	manifest := filepath.Join(dir, "wallet.json")
	if err := os.WriteFile(manifest, []byte(walletManifest), 0o600); err != nil {
		t.Fatal(err)
	}
	key := keyRe.FindString(admin(t, "", "key", "create", "-db", db, "-tenant", "ten_acme",
		"-agent-name", "payments-agent", "-agent-version", "1.0.0"))
	admin(t, "", "subject", "set", "-db", db, "-tenant", "ten_acme", "-id", "usr_1",
		"-type", "user", "-role", "driver", "-contact", "+2348012345678")
	admin(t, "", "tool", "register", "-db", db, "-tenant", "ten_acme", "-manifest", manifest)
	admin(t, "", "grant", "-db", db, "-tenant", "ten_acme", "-agent-name", "payments-agent", "-tool", "wallet", "-ops", "balance,withdraw")
	admin(t, "super-secret-rail-token\n", "secret", "enroll", "-db", db, "-tenant", "ten_acme", "-tool", "wallet")
	admin(t, "", "upstream", "set", "-db", db, "-tenant", "ten_acme", "-tool", "wallet", "-url", "https://rail.example/{operation}")
	return db, key
}

func digestOf(t *testing.T, db string) string {
	t.Helper()
	m := digestRe.FindStringSubmatch(admin(t, "", "key", "list", "-db", db))
	if m == nil {
		t.Fatal("no key in listing")
	}
	return m[1]
}

// Revocation must bite on a server that is already running: the directory
// below was opened before the revoke, exactly like `serve -db`.
func TestRevokedKeyIsRejectedWithoutRestart(t *testing.T) {
	db, key := provisioned(t)

	live, err := persistence.Open(db)
	if err != nil {
		t.Fatal(err)
	}
	defer live.Close()
	dir := identity.NewDirectoryWithBackend(live.IdentityBackend())
	if _, err := dir.Authenticate(key); err != nil {
		t.Fatalf("key did not work before revocation: %v", err)
	}

	admin(t, "", "key", "revoke", "-db", db, "-digest", digestOf(t, db))

	if _, err := dir.Authenticate(key); err == nil {
		t.Fatal("a revoked key still authenticates on the running directory")
	}
}

func TestRotateReplacesKeyWithSameIdentity(t *testing.T) {
	db, oldKey := provisioned(t)
	out := admin(t, "", "key", "rotate", "-db", db, "-digest", digestOf(t, db))
	newKey := keyRe.FindString(out)
	if newKey == "" || newKey == oldKey {
		t.Fatalf("rotation did not mint a new key:\n%s", out)
	}

	d, _ := persistence.Open(db)
	defer d.Close()
	dir := identity.NewDirectoryWithBackend(d.IdentityBackend())
	if _, err := dir.Authenticate(oldKey); err == nil {
		t.Error("the old key survived rotation")
	}
	k, err := dir.Authenticate(newKey)
	if err != nil {
		t.Fatalf("the new key does not authenticate: %v", err)
	}
	if k.Tenant != "ten_acme" || k.AgentName != "payments-agent" || k.AgentVersion != "1.0.0" || k.Class != identity.KeyClassDataPlane {
		t.Errorf("rotated key has a different identity: %+v", k)
	}
}

func TestRevokeRefusesAmbiguousOrShortPrefix(t *testing.T) {
	db, _ := provisioned(t)
	admin(t, "", "key", "create", "-db", db, "-tenant", "ten_acme", "-agent-name", "x", "-agent-version", "1")
	var out bytes.Buffer
	for _, prefix := range []string{"abc", "", "zzzzzzzzzzzz"} {
		if err := cmdAdmin([]string{"key", "revoke", "-db", db, "-digest", prefix}, strings.NewReader(""), &out); err == nil {
			t.Errorf("prefix %q accepted", prefix)
		}
	}
}

// Listings are for operators, and still must not disclose key material,
// secrets or full contact numbers.
func TestListingsDiscloseNothingSensitive(t *testing.T) {
	db, key := provisioned(t)
	all := admin(t, "", "show", "-db", db) + admin(t, "", "audit", "-db", db)

	for name, secret := range map[string]string{
		"api key":        key,
		"key body":       key[len("rtx_dp_"):],
		"rail secret":    "super-secret-rail-token",
		"contact number": "+2348012345678",
	} {
		if strings.Contains(all, secret) {
			t.Errorf("%s disclosed in admin output", name)
		}
	}
	if !strings.Contains(all, "••••5678") {
		t.Error("contact not shown masked")
	}
	if !strings.Contains(all, "ENFORCED -> https://rail.example/{operation}") {
		t.Errorf("tool enforcement mode not shown:\n%s", all)
	}
}

func TestRevocationsTakeEffect(t *testing.T) {
	db, key := provisioned(t)
	admin(t, "", "grant", "revoke", "-db", db, "-tenant", "ten_acme", "-agent-name", "payments-agent", "-tool", "wallet", "-ops", "withdraw")
	admin(t, "", "secret", "remove", "-db", db, "-tenant", "ten_acme", "-tool", "wallet")
	admin(t, "", "upstream", "remove", "-db", db, "-tenant", "ten_acme", "-tool", "wallet")
	admin(t, "", "subject", "remove", "-db", db, "-tenant", "ten_acme", "-id", "usr_1")

	d, _ := persistence.Open(db)
	defer d.Close()
	ids := identity.NewDirectoryWithBackend(d.IdentityBackend())
	k, _ := ids.Authenticate(key)
	p := ids.Resolve(k, "usr_1", "")
	if _, trusted := p.TrustedSubjectRole(); trusted {
		t.Error("a removed subject is still vouched for")
	}

	reg := tools.NewRegistryWithBackend(d.ToolBackend())
	agent := ids.Resolve(k, "", "")
	if _, _, err := reg.Resolve(agent, "wallet", "withdraw"); err == nil {
		t.Error("a revoked grant still resolves")
	}
	if _, _, err := reg.Resolve(agent, "wallet", "balance"); err != nil {
		t.Errorf("an unrelated grant was lost: %v", err)
	}
	if d.SecretStore().Enrolled("ten_acme", "wallet") {
		t.Error("secret still enrolled after removal")
	}
	if _, ok, _ := d.UpstreamStore().Get("ten_acme", "wallet"); ok {
		t.Error("upstream still configured after removal")
	}

	admin(t, "", "tool", "status", "-db", db, "-tenant", "ten_acme", "-tool", "wallet", "-status", "disabled")
	if _, _, err := reg.Resolve(agent, "wallet", "balance"); err == nil {
		t.Error("a disabled tool still resolves")
	}

	// Removing what is not there is an error, not a silent success.
	var out bytes.Buffer
	if err := cmdAdmin([]string{"secret", "remove", "-db", db, "-tenant", "ten_acme", "-tool", "wallet"}, strings.NewReader(""), &out); err == nil {
		t.Error("removing an absent secret reported success")
	}
}

// Every change lands in the audit log, and editing the log is detected.
func TestAuditRecordsEveryChangeAndDetectsTampering(t *testing.T) {
	db, _ := provisioned(t)
	admin(t, "", "key", "revoke", "-db", db, "-digest", digestOf(t, db))

	log := admin(t, "", "audit", "-db", db)
	for _, action := range []string{"key.create", "subject.set", "tool.register", "grant.add", "secret.enroll", "upstream.set", "key.revoke"} {
		if !strings.Contains(log, action) {
			t.Errorf("audit log missing %s:\n%s", action, log)
		}
	}
	if out := admin(t, "", "audit", "-db", db, "-verify"); !strings.Contains(out, "OK: 7 audit") {
		t.Fatalf("intact chain did not verify:\n%s", out)
	}

	// Someone with database access quietly rewrites history.
	raw, err := sql.Open("sqlite", "file:"+db)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := raw.Exec(`UPDATE admin_audit SET action = 'key.create' WHERE action = 'key.revoke'`); err != nil {
		t.Fatal(err)
	}
	raw.Close()

	var out bytes.Buffer
	if err := cmdAdmin([]string{"audit", "-db", db, "-verify"}, strings.NewReader(""), &out); err == nil {
		t.Fatalf("an edited audit entry passed verification:\n%s", out.String())
	}
}
