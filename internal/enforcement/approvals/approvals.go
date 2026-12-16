package approvals

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"time"

	"github.com/chrisokeke147/runtimex/internal/core/decision"
	"github.com/chrisokeke147/runtimex/internal/core/principal"
)

// Errors returned by the Manager.
var (
	ErrUnknownRequest  = errors.New("approvals: no such pending request")
	ErrRequestExpired  = errors.New("approvals: request has expired")
	ErrNotAuthorized   = errors.New("approvals: responder is not authorized for this request")
	ErrNoChannel       = errors.New("approvals: no channel registered for this request")
	ErrAlreadyResolved = errors.New("approvals: request has already been resolved")
)

// Request is a pending approval dispatched to a human.
//
// It carries no parameter values — only the hash the approval will be bound to
// and a short, caller-supplied summary safe to show a person. The summary must
// not contain secrets; it exists so an approver knows what they are confirming.
type Request struct {
	ID             string
	Tenant         principal.TenantID
	ParametersHash string
	Channel        string
	Approvers      []string
	Summary        string
	ExpiresAt      time.Time

	// Subject is the subject the action was requested for, as RuntimeX resolved
	// it — never a value from the request body. A channel uses it to resolve an
	// approver selector such as "subject:self" to an address held in the
	// directory. Empty for an autonomous agent acting for no subject.
	Subject principal.SubjectID
}

// Channel delivers an approval request to a human and, later, attests that a
// response genuinely came from an authorized approver.
//
// Implementations live in internal/adapters. A Channel is trusted to establish
// authenticity out of band — an OTP only the subject holds, a signed callback —
// and the Manager relies on that attestation rather than re-deriving it.
type Channel interface {
	// Name is the identifier a policy's `channel` field names.
	Name() string

	// Deliver sends the request to its approver(s). It must not block on a human
	// response; that arrives later through the Manager's Respond.
	Deliver(ctx context.Context, r Request) error
}

// Recorder records a granted approval so a re-evaluation sees it. The PDP's
// ApprovalStore satisfies this; keeping it an interface here avoids a dependency
// cycle and keeps the Manager storage-agnostic.
type Recorder interface {
	Approve(tenant principal.TenantID, parametersHash string) error
}

// PendingStore holds requests awaiting a response.
type PendingStore interface {
	Put(r Request) error
	Get(id string) (Request, bool, error)
	Delete(id string) error
}

// IDGenerator produces request identifiers.
type IDGenerator func() string

// Manager orchestrates the approval loop.
type Manager struct {
	channels map[string]Channel
	pending  PendingStore
	recorder Recorder
	newID    IDGenerator
	now      func() time.Time
}

// Options configures a Manager. Recorder is required; a Manager with no channels
// can still be constructed but will reject Open until one is registered.
type Options struct {
	Recorder Recorder
	Pending  PendingStore
	NewID    IDGenerator
	Now      func() time.Time
}

// New builds a Manager.
func New(o Options) (*Manager, error) {
	if o.Recorder == nil {
		return nil, errors.New("approvals: a recorder is required")
	}
	m := &Manager{
		channels: map[string]Channel{},
		pending:  o.Pending,
		recorder: o.Recorder,
		newID:    o.NewID,
		now:      o.Now,
	}
	if m.pending == nil {
		m.pending = NewMemoryPendingStore()
	}
	if m.newID == nil {
		m.newID = defaultID
	}
	if m.now == nil {
		m.now = time.Now
	}
	return m, nil
}

// Register adds a delivery channel.
func (m *Manager) Register(c Channel) {
	m.channels[c.Name()] = c
}

// Open dispatches an approval request for a REQUIRE_APPROVAL decision and
// returns the request id.
//
// It reads the terms from the decision itself rather than from arguments, so the
// channel, approvers, and timeout are exactly what policy required and cannot be
// widened here.
func (m *Manager) Open(ctx context.Context, d decision.Decision, summary string) (Request, error) {
	if d.Verdict != decision.VerdictRequireApproval {
		return Request{}, fmt.Errorf("approvals: decision %s is not REQUIRE_APPROVAL", d.Verdict)
	}
	req, ok := d.ApprovalRequirement()
	if !ok {
		return Request{}, errors.New("approvals: decision carries no approval requirement")
	}
	ch, ok := m.channels[req.Channel]
	if !ok {
		return Request{}, fmt.Errorf("%w: %q", ErrNoChannel, req.Channel)
	}

	r := Request{
		ID:             m.newID(),
		Tenant:         d.Tenant,
		ParametersHash: d.ParametersHash,
		Channel:        req.Channel,
		Approvers:      append([]string(nil), req.Approvers...),
		Summary:        summary,
		ExpiresAt:      m.now().UTC().Add(req.Timeout),
	}
	// Bind the request to the subject only when RuntimeX vouched for it. An
	// unverified subject id is just a string the caller supplied; resolving an
	// approver address from it would let the caller pick whose phone the code
	// goes to.
	if _, trusted := d.Principal.TrustedSubjectRole(); trusted {
		r.Subject = d.Principal.Subject.ID
	}
	if err := m.pending.Put(r); err != nil {
		return Request{}, err
	}
	if err := ch.Deliver(ctx, r); err != nil {
		// Delivery failed, so nothing is pending: remove the request rather than
		// leaving one no human will ever answer.
		_ = m.pending.Delete(r.ID)
		return Request{}, fmt.Errorf("approvals: delivery failed: %w", err)
	}
	return r, nil
}

// Decision is a responder's answer.
type Decision struct {
	// Approved is the answer. A false value denies; the request is closed and no
	// approval is recorded.
	Approved bool

	// Responder identifies who answered, for the audit trail.
	Responder string

	// Authorized is the channel's attestation that the responder was entitled to
	// answer this request — a verified OTP, a signed callback. The Manager
	// refuses to record an approval without it, so authenticity is the channel's
	// responsibility and the Manager's precondition.
	Authorized bool
}

// Respond resolves a pending request.
//
// On an authorized approval it records the approval (bound to the tenant and
// parameter hash) and closes the request. On denial, expiry, or a missing
// authorization it records nothing and, except for the not-found case, closes
// the request. A re-evaluation after a denial or timeout therefore still sees no
// approval.
func (m *Manager) Respond(id string, resp Decision) error {
	r, ok, err := m.pending.Get(id)
	if err != nil {
		return err
	}
	if !ok {
		return ErrUnknownRequest
	}

	if !m.now().Before(r.ExpiresAt) {
		// Expired: close it and record nothing. The gate denies by omission.
		_ = m.pending.Delete(id)
		return ErrRequestExpired
	}

	if !resp.Approved {
		_ = m.pending.Delete(id)
		return nil // a denial is a valid, recorded-nowhere outcome
	}

	if !resp.Authorized {
		// An approval the channel could not authenticate is not an approval.
		// The request stays open so a genuine, authorized response can still
		// arrive before the timeout.
		return ErrNotAuthorized
	}

	if err := m.recorder.Approve(r.Tenant, r.ParametersHash); err != nil {
		return fmt.Errorf("approvals: cannot record approval: %w", err)
	}
	_ = m.pending.Delete(id)
	return nil
}

// Pending reports whether a request is still awaiting a response, for
// observability.
func (m *Manager) Pending(id string) bool {
	r, ok, err := m.pending.Get(id)
	if err != nil || !ok {
		return false
	}
	return m.now().Before(r.ExpiresAt)
}

// MemoryPendingStore holds pending requests in memory.
//
// A restart drops pending requests, which is the safe direction: a forgotten
// request simply never records an approval, so the action stays blocked. For
// deployments that want an in-flight approval to survive a restart, a durable
// PendingStore (persistence.PendingApprovalStore, wired by `serve -db`) slots in
// behind the same interface.
type MemoryPendingStore struct {
	mu sync.RWMutex
	m  map[string]Request
}

func NewMemoryPendingStore() *MemoryPendingStore {
	return &MemoryPendingStore{m: map[string]Request{}}
}

func (s *MemoryPendingStore) Put(r Request) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.m[r.ID] = r
	return nil
}

func (s *MemoryPendingStore) Get(id string) (Request, bool, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	r, ok := s.m[id]
	return r, ok, nil
}

func (s *MemoryPendingStore) Delete(id string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.m, id)
	return nil
}
