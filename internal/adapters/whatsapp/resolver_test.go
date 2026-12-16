package whatsapp_test

import (
	"context"
	"strings"
	"testing"

	"github.com/chrisokeke147/runtimex/internal/adapters/whatsapp"
	"github.com/chrisokeke147/runtimex/internal/core/principal"
	"github.com/chrisokeke147/runtimex/internal/enforcement/identity"
)

func directory(t *testing.T) *identity.Directory {
	t.Helper()
	d := identity.NewDirectory()
	if err := d.AddSubject("ten_try", identity.Subject{ID: "usr_083", Type: "user", Role: "driver", Contact: "+12025550183"}); err != nil {
		t.Fatal(err)
	}
	return d
}

func TestDirectoryNumbersResolvesSelf(t *testing.T) {
	r := whatsapp.DirectoryNumbers{Dir: directory(t)}
	n, ok := r.Number("ten_try", "usr_083", whatsapp.ApproverSelf)
	if !ok || n != "+12025550183" {
		t.Fatalf("got %q, %v", n, ok)
	}
}

func TestDirectoryNumbersDeclinesWhatItCannotVouchFor(t *testing.T) {
	r := whatsapp.DirectoryNumbers{Dir: directory(t)}
	cases := map[string]struct {
		subject  principal.SubjectID
		approver string
	}{
		"role approver":   {"usr_083", "role:finance"},
		"no subject":      {"", whatsapp.ApproverSelf},
		"unknown subject": {"usr_999", whatsapp.ApproverSelf},
	}
	for name, c := range cases {
		if n, ok := r.Number("ten_try", c.subject, c.approver); ok {
			t.Errorf("%s: resolved to %q", name, n)
		}
	}
	if _, ok := (whatsapp.DirectoryNumbers{}).Number("ten_try", "usr_083", whatsapp.ApproverSelf); ok {
		t.Error("resolver with no directory resolved a number")
	}
}

// The directory is authoritative: a fallback placed after it must never override
// the registered number.
func TestChainPrefersDirectory(t *testing.T) {
	c := whatsapp.Chain{
		whatsapp.DirectoryNumbers{Dir: directory(t)},
		staticNumbers{number: "+2348019999999", ok: true},
	}
	n, _ := c.Number("ten_try", "usr_083", whatsapp.ApproverSelf)
	if n != "+12025550183" {
		t.Fatalf("chain returned %q, want the directory number", n)
	}
	// ...and the fallback answers only when the directory has nothing.
	n, ok := c.Number("ten_try", "", "role:finance")
	if !ok || n != "+2348019999999" {
		t.Fatalf("fallback not consulted: %q, %v", n, ok)
	}
}

func TestDeliverSendsToDirectoryContact(t *testing.T) {
	tr := &recordingTransport{}
	ch := whatsapp.New(tr, whatsapp.DirectoryNumbers{Dir: directory(t)})
	r := request("req_dir")
	r.Subject = "usr_083"
	if err := ch.Deliver(context.Background(), r); err != nil {
		t.Fatalf("deliver: %v", err)
	}
	if to, _, n := tr.snapshot(); n != 1 || to != "+12025550183" {
		t.Fatalf("sent %d message(s) to %q, want one to the registered contact", n, to)
	}
}

// Without a verified subject on the request there is nobody to confirm, so
// nothing is sent — and an approval that is never delivered is never granted.
func TestDeliverWithoutSubjectSendsNothing(t *testing.T) {
	tr := &recordingTransport{}
	ch := whatsapp.New(tr, whatsapp.DirectoryNumbers{Dir: directory(t)})
	if err := ch.Deliver(context.Background(), request("req_nosub")); err == nil {
		t.Fatal("delivery succeeded with no subject to resolve")
	}
	if _, _, n := tr.snapshot(); n != 0 {
		t.Fatalf("%d message(s) sent", n)
	}
}

func TestDeliverRefusesInvalidNumber(t *testing.T) {
	for _, bad := range []string{"+234", "2348010000000", "+0348010000000", "+23480100000001234", "whatsapp:+2348010000000", ""} {
		tr := &recordingTransport{}
		ch := whatsapp.New(tr, staticNumbers{number: bad, ok: true})
		err := ch.Deliver(context.Background(), request("req_bad"))
		if err == nil {
			t.Errorf("%q: delivery accepted an invalid number", bad)
			continue
		}
		if bad != "" && strings.Contains(err.Error(), bad) {
			t.Errorf("%q: error echoed the configured value: %v", bad, err)
		}
		if _, _, n := tr.snapshot(); n != 0 {
			t.Errorf("%q: a message was sent", bad)
		}
	}
}

func TestValidNumber(t *testing.T) {
	for _, good := range []string{"+2348010000000", "+12025550183", "+4420712345"} {
		if !whatsapp.ValidNumber(good) {
			t.Errorf("%q rejected", good)
		}
	}
}
