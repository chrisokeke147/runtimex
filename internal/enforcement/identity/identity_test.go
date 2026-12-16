package identity_test

import (
	"testing"

	"github.com/chrisokeke147/runtimex/internal/core/principal"
	"github.com/chrisokeke147/runtimex/internal/enforcement/identity"
)

func TestContactResolvesRegisteredSubject(t *testing.T) {
	d := identity.NewDirectory()
	if err := d.AddSubject("ten_a", identity.Subject{ID: "u1", Type: "user", Role: "r", Contact: "+12025550183"}); err != nil {
		t.Fatal(err)
	}
	n, ok := d.Contact("ten_a", "u1")
	if !ok || n != "+12025550183" {
		t.Fatalf("contact = %q, %v", n, ok)
	}
}

func TestContactFailsClosed(t *testing.T) {
	d := identity.NewDirectory()
	_ = d.AddSubject("ten_a", identity.Subject{ID: "u1", Type: "user", Role: "r", Contact: "+12025550183"})
	_ = d.AddSubject("ten_a", identity.Subject{ID: "u2", Type: "user", Role: "r"}) // no contact

	cases := map[string]struct {
		tenant principal.TenantID
		id     principal.SubjectID
	}{
		"unknown subject":         {"ten_a", "nobody"},
		"subject without contact": {"ten_a", "u2"},
		"other tenant":            {"ten_b", "u1"},
		"empty id":                {"ten_a", ""},
		"empty tenant":            {"", "u1"},
	}
	for name, c := range cases {
		if n, ok := d.Contact(c.tenant, c.id); ok {
			t.Errorf("%s: resolved to %q, want no contact", name, n)
		}
	}
}

// Contact details must never ride along into the principal: a decision and its
// evidence record are built from the principal, and neither needs a phone number.
func TestResolveDoesNotExposeContact(t *testing.T) {
	d := identity.NewDirectory()
	_ = d.AddSubject("ten_a", identity.Subject{ID: "u1", Type: "user", Role: "driver", Contact: "+12025550183"})
	_ = d.AddKey("rtx_key_000000000000000", identity.Key{Class: identity.KeyClassDataPlane, Tenant: "ten_a", AgentName: "a", AgentVersion: "1"})
	k, err := d.Authenticate("rtx_key_000000000000000")
	if err != nil {
		t.Fatal(err)
	}
	p := d.Resolve(k, "u1", "")
	if p.Subject == nil || p.Subject.Role != "driver" {
		t.Fatalf("subject not resolved: %+v", p.Subject)
	}
	if got := p.String(); containsDigits(got, "5550183") {
		t.Errorf("principal rendering leaked the contact: %s", got)
	}
}

func containsDigits(s, sub string) bool {
	for i := 0; i+len(sub) <= len(s); i++ {
		if s[i:i+len(sub)] == sub {
			return true
		}
	}
	return false
}

func TestRoleContactsExcludesRequesterAndIsTenantScoped(t *testing.T) {
	d := identity.NewDirectory()
	add := func(ten principal.TenantID, id, role, contact string) {
		t.Helper()
		if err := d.AddSubject(ten, identity.Subject{ID: principal.SubjectID(id), Type: "user", Role: role, Contact: contact}); err != nil {
			t.Fatal(err)
		}
	}
	add("ten_a", "fin_2", "finance", "+12025550102")
	add("ten_a", "fin_1", "finance", "+12025550101")
	add("ten_a", "fin_nocontact", "finance", "")
	add("ten_a", "drv_1", "driver", "+12025550199")
	add("ten_b", "fin_x", "finance", "+12025550177")

	got := d.RoleContacts("ten_a", "finance", "")
	if len(got) != 2 || got[0] != "+12025550101" || got[1] != "+12025550102" {
		t.Fatalf("roster = %v, want both finance members in id order", got)
	}
	// Separation of duties: fin_1 requesting cannot be on its own roster.
	if got := d.RoleContacts("ten_a", "finance", "fin_1"); len(got) != 1 || got[0] != "+12025550102" {
		t.Fatalf("requester not excluded: %v", got)
	}
	if got := d.RoleContacts("ten_a", "nobody", ""); len(got) != 0 {
		t.Fatalf("empty role resolved to %v", got)
	}
	for _, n := range d.RoleContacts("ten_a", "finance", "") {
		if n == "+12025550177" {
			t.Fatal("another tenant's member is on the roster")
		}
	}
}

func TestRoleContactsIsCapped(t *testing.T) {
	d := identity.NewDirectory()
	for i := 0; i < identity.MaxRoster+5; i++ {
		id := principal.SubjectID("m" + string(rune('a'+i)))
		_ = d.AddSubject("ten_a", identity.Subject{ID: id, Type: "user", Role: "ops", Contact: "+120255501" + string(rune('0'+i%10)) + string(rune('0'+i/10))})
	}
	if got := d.RoleContacts("ten_a", "ops", ""); len(got) != identity.MaxRoster {
		t.Fatalf("roster of %d, want capped at %d", len(got), identity.MaxRoster)
	}
}
