package whatsapp_test

import (
	"context"
	"regexp"
	"sync"
	"testing"

	"github.com/chrisokeke147/runtimex/internal/adapters/whatsapp"
	"github.com/chrisokeke147/runtimex/internal/core/principal"
	"github.com/chrisokeke147/runtimex/internal/enforcement/approvals"
	"github.com/chrisokeke147/runtimex/internal/enforcement/identity"
)

// fanoutTransport records every message, by recipient.
type fanoutTransport struct {
	mu   sync.Mutex
	sent map[string]string
}

func (f *fanoutTransport) Send(_ context.Context, to, body string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.sent == nil {
		f.sent = map[string]string{}
	}
	f.sent[to] = body
	return nil
}

var roleCode = regexp.MustCompile(`code (\d{6})`)

func (f *fanoutTransport) code(t *testing.T, to string) string {
	t.Helper()
	f.mu.Lock()
	defer f.mu.Unlock()
	m := roleCode.FindStringSubmatch(f.sent[to])
	if m == nil {
		t.Fatalf("no code sent to %s", to)
	}
	return m[1]
}

const (
	alice    = "+12025550101" // finance
	bob      = "+12025550102" // finance
	mallory  = "+12025550103" // finance AND the requester
	driverNo = "+12025550183"
)

func financeDirectory(t *testing.T) *identity.Directory {
	t.Helper()
	d := identity.NewDirectory()
	for id, s := range map[string]identity.Subject{
		"fin_alice":   {Type: "user", Role: "finance", Contact: alice},
		"fin_bob":     {Type: "user", Role: "finance", Contact: bob},
		"fin_mallory": {Type: "user", Role: "finance", Contact: mallory},
		"usr_083":     {Type: "user", Role: "driver", Contact: driverNo},
	} {
		s.ID = principal.SubjectID(id)
		if err := d.AddSubject("ten_try", s); err != nil {
			t.Fatal(err)
		}
	}
	return d
}

func roleRequest(id string, subject principal.SubjectID) approvals.Request {
	r := request(id)
	r.Approvers = []string{"role:finance"}
	r.Subject = subject
	return r
}

func TestRoleApprovalReachesEveryMemberWithDistinctCodes(t *testing.T) {
	tr := &fanoutTransport{}
	ch := whatsapp.New(tr, whatsapp.DirectoryNumbers{Dir: financeDirectory(t)})
	if err := ch.Deliver(context.Background(), roleRequest("apr_role1", "usr_083")); err != nil {
		t.Fatalf("deliver: %v", err)
	}
	a, b, m := tr.code(t, alice), tr.code(t, bob), tr.code(t, mallory)
	if a == b && b == m {
		t.Fatal("every approver received the same code")
	}
	if _, ok := tr.sent[driverNo]; ok {
		t.Fatal("the requester (not in the role) received a code")
	}
}

// Separation of duties: a requester who holds the approving role must not
// receive a code for their own request.
func TestRequesterIsNotOnTheirOwnRoster(t *testing.T) {
	tr := &fanoutTransport{}
	ch := whatsapp.New(tr, whatsapp.DirectoryNumbers{Dir: financeDirectory(t)})
	if err := ch.Deliver(context.Background(), roleRequest("apr_self", "fin_mallory")); err != nil {
		t.Fatalf("deliver: %v", err)
	}
	if _, ok := tr.sent[mallory]; ok {
		t.Fatal("the requester was sent a code to approve their own request")
	}
	if len(tr.sent) != 2 {
		t.Fatalf("sent to %d approvers, want the 2 other finance members", len(tr.sent))
	}
}

// Excluded by number too: a requester whose phone is registered to a role
// member (a shared device) still gets no code.
func TestRequesterSharingANumberIsExcluded(t *testing.T) {
	d := financeDirectory(t)
	if err := d.AddSubject("ten_try", identity.Subject{ID: "usr_shared", Type: "user", Role: "driver", Contact: bob}); err != nil {
		t.Fatal(err)
	}
	tr := &fanoutTransport{}
	ch := whatsapp.New(tr, whatsapp.DirectoryNumbers{Dir: d})
	if err := ch.Deliver(context.Background(), roleRequest("apr_shared", "usr_shared")); err != nil {
		t.Fatalf("deliver: %v", err)
	}
	if _, ok := tr.sent[bob]; ok {
		t.Fatal("a code went to the requester's own number via a role member")
	}
}

// A code sent to one approver verifies only from that approver's number.
func TestRoleCodesAreBoundToTheirRecipient(t *testing.T) {
	tr := &fanoutTransport{}
	ch := whatsapp.New(tr, whatsapp.DirectoryNumbers{Dir: financeDirectory(t)})
	_ = ch.Deliver(context.Background(), roleRequest("apr_bind", "usr_083"))
	aliceCode := tr.code(t, alice)

	if id, d, matched := ch.VerifyInbound(bob, aliceCode); !matched || d.Authorized {
		t.Fatalf("Alice's code verified from Bob's number (matched=%v id=%s)", matched, id)
	}
	id, d, matched := ch.VerifyInbound("whatsapp:"+alice, "Approve "+aliceCode)
	if !matched || !d.Authorized {
		t.Fatal("Alice's own code did not verify from her number")
	}
	if id != "apr_bind" {
		t.Fatalf("inbound resolved to %q, want the request id apr_bind", id)
	}
}

func TestEmptyRoleSendsNothing(t *testing.T) {
	tr := &fanoutTransport{}
	ch := whatsapp.New(tr, whatsapp.DirectoryNumbers{Dir: financeDirectory(t)})
	r := request("apr_empty")
	r.Approvers = []string{"role:auditors"}
	if err := ch.Deliver(context.Background(), r); err == nil {
		t.Fatal("delivery succeeded for a role with no members")
	}
	if len(tr.sent) != 0 {
		t.Fatal("a message was sent for an empty role")
	}
}

func TestReservedCharacterInRequestIDRefused(t *testing.T) {
	tr := &fanoutTransport{}
	ch := whatsapp.New(tr, whatsapp.DirectoryNumbers{Dir: financeDirectory(t)})
	if err := ch.Deliver(context.Background(), roleRequest("apr#1", "usr_083")); err == nil {
		t.Fatal("a request id containing the code separator was accepted")
	}
}
