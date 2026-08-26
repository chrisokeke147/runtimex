// Package whatsapp is an approval Channel that confirms consequential actions
// over WhatsApp with a one-time code.
//
// It is an adapter: it lives outside the enforcement core and depends on it,
// never the other way round. RuntimeX's decision path knows only the abstract
// approvals.Channel interface; this package is one implementation of it, and the
// TRY deployment's out-of-band OTP loop is exactly this.
//
// # How authorization is established
//
// On delivery, the adapter generates a one-time code, stores its hash against
// the request, and sends the code to the subject's registered WhatsApp number.
// The subject replies with the code. Verify checks it — constant-time, single-
// use, expiring with the request — and only a correct code yields an authorized
// response. The code is what proves the responder is the subject: it was sent to
// a number only they control, and RuntimeX never sees it until they return it.
//
// The adapter does not send messages itself; it calls a Transport. The real
// provider (Twilio, Meta's Cloud API) is a thin Transport implementation
// configured at deployment. Tests use a recording Transport, so the whole loop
// is exercised without a network or a provider account.
//
// # What is never sent
//
// The delivered message carries the human-readable summary and the code. It
// carries no secrets and no raw parameters — the summary is built upstream from
// values already deemed safe to show a person.
package whatsapp

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"fmt"
	"math/big"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/runtimex/runtimex/internal/core/principal"
	"github.com/runtimex/runtimex/internal/enforcement/approvals"
)

// ChannelName is the value a policy's `channel` field uses to select this
// adapter.
const ChannelName = "whatsapp"

// codeDigits is the OTP length. Six digits is the familiar norm; the security
// comes from single use and a short expiry, not from length, and the request id
// is already unguessable.
const codeDigits = 6

// codePattern extracts the one-time code from an inbound reply, which may wrap
// it in words ("Approve 123456"). Anchoring on exactly codeDigits digits keeps
// a longer number (an amount a user might echo) from being mistaken for a code.

// Transport sends a WhatsApp message. The real provider client implements this;
// tests supply a recording double. Keeping it this small means the adapter has
// no provider-specific surface and no network code of its own to get wrong.
type Transport interface {
	Send(ctx context.Context, toNumber, body string) error
}

// NumberResolver maps a subject to the WhatsApp number RuntimeX will send the
// code to. The number lives server-side (in TRY's case, the phone number that
// anchors identity), never in the request, so an agent cannot redirect the code
// to itself.
type NumberResolver interface {
	Number(tenant principal.TenantID, approver string) (string, bool)
}

// Channel is the WhatsApp approval adapter.
type Channel struct {
	transport Transport
	numbers   NumberResolver
	now       func() time.Time

	mu           sync.Mutex
	codes        map[string]codeEntry // request id -> hashed code
	requestByNum map[string]string    // recipient number -> latest pending request id
}

type codeEntry struct {
	hash      string
	expiresAt time.Time
	number    string
}

// Option customises a Channel.
type Option func(*Channel)

// WithClock overrides the clock, for tests.
func WithClock(now func() time.Time) Option { return func(c *Channel) { c.now = now } }

// New builds a WhatsApp channel. A delivered code expires with its request,
// whose lifetime the policy's approval timeout set — the adapter does not keep a
// separate clock.
func New(t Transport, numbers NumberResolver, opts ...Option) *Channel {
	c := &Channel{
		transport:    t,
		numbers:      numbers,
		now:          time.Now,
		codes:        map[string]codeEntry{},
		requestByNum: map[string]string{},
	}
	for _, o := range opts {
		o(c)
	}
	return c
}

// Name implements approvals.Channel.
func (c *Channel) Name() string { return ChannelName }

// Deliver generates a code, stores its hash, and sends it to the subject.
func (c *Channel) Deliver(ctx context.Context, r approvals.Request) error {
	number, ok := c.resolve(r)
	if !ok {
		return fmt.Errorf("whatsapp: no number registered for the approver of request %s", r.ID)
	}

	code, err := generateCode()
	if err != nil {
		return err
	}
	sum := sha256.Sum256([]byte(code))
	c.mu.Lock()
	c.codes[r.ID] = codeEntry{hash: hex.EncodeToString(sum[:]), expiresAt: r.ExpiresAt, number: number}
	// Index by number so an inbound reply, which carries only the sender's
	// number and the code, can be mapped back to its request. A newer request
	// to the same number supersedes an older one.
	c.requestByNum[number] = r.ID
	c.mu.Unlock()

	body := fmt.Sprintf("RuntimeX approval required: %s\nReply with code %s to approve. It expires shortly. If you did not request this, ignore this message.",
		r.Summary, code)
	if err := c.transport.Send(ctx, number, body); err != nil {
		c.mu.Lock()
		delete(c.codes, r.ID) // nothing was delivered; do not leave a live code
		if c.requestByNum[number] == r.ID {
			delete(c.requestByNum, number)
		}
		c.mu.Unlock()
		return err
	}
	return nil
}

// resolve finds the number for the request's first resolvable approver.
//
// "subject:self" is the common TRY case: the code goes to the subject's own
// registered number. Other approver selectors (a named role) resolve through the
// same NumberResolver.
func (c *Channel) resolve(r approvals.Request) (string, bool) {
	for _, a := range r.Approvers {
		if n, ok := c.numbers.Number(r.Tenant, a); ok {
			return n, true
		}
	}
	return "", false
}

// Verify checks a code a subject replied with and returns an approvals.Decision.
//
// A correct, unexpired, single-use code yields an authorized approval. Anything
// else — wrong code, expired, unknown request, or reuse — yields an
// unauthorized response, which the Manager refuses to record. The comparison is
// constant time so a wrong code leaks nothing through timing, and a used code is
// consumed so it cannot be replayed.
func (c *Channel) Verify(requestID, code, responder string) approvals.Decision {
	c.mu.Lock()
	entry, ok := c.codes[requestID]
	c.mu.Unlock()

	if !ok {
		return approvals.Decision{Approved: true, Responder: responder, Authorized: false}
	}
	if !c.now().Before(entry.expiresAt) {
		c.consume(requestID)
		return approvals.Decision{Approved: true, Responder: responder, Authorized: false}
	}

	sum := sha256.Sum256([]byte(strings.TrimSpace(code)))
	got := hex.EncodeToString(sum[:])
	if subtle.ConstantTimeCompare([]byte(got), []byte(entry.hash)) != 1 {
		return approvals.Decision{Approved: true, Responder: responder, Authorized: false}
	}

	// Correct code: consume it so it cannot be reused, and authorize.
	c.consume(requestID)
	return approvals.Decision{Approved: true, Responder: responder, Authorized: true}
}

func (c *Channel) consume(requestID string) {
	c.mu.Lock()
	if e, ok := c.codes[requestID]; ok {
		if c.requestByNum[e.number] == requestID {
			delete(c.requestByNum, e.number)
		}
	}
	delete(c.codes, requestID)
	c.mu.Unlock()
}

// extractCode pulls the OTP out of a free-form reply body.
func extractCode(body string) string {
	return codePattern.FindString(body)
}

// VerifyInbound maps an inbound WhatsApp reply -- the sender's number and the
// code they texted -- to a pending request and verifies it.
//
// It returns the request id so the caller can resolve the approval through the
// Manager, plus the verification decision. matched is false when the number has
// no pending request at all, so a stray inbound message is a no-op rather than
// an error. Normalisation strips a leading "whatsapp:" the provider may add.
func (c *Channel) VerifyInbound(fromNumber, code string) (requestID string, d approvals.Decision, matched bool) {
	fromNumber = strings.TrimPrefix(fromNumber, "whatsapp:")

	c.mu.Lock()
	id, ok := c.requestByNum[fromNumber]
	c.mu.Unlock()
	if !ok {
		return "", approvals.Decision{}, false
	}
	return id, c.Verify(id, extractCode(code), fromNumber), true
}

func generateCode() (string, error) {
	max := big.NewInt(1)
	for i := 0; i < codeDigits; i++ {
		max.Mul(max, big.NewInt(10))
	}
	n, err := rand.Int(rand.Reader, max)
	if err != nil {
		return "", errors.New("whatsapp: cannot generate a one-time code")
	}
	return fmt.Sprintf("%0*d", codeDigits, n), nil
}

// codePattern matches exactly codeDigits digits on a word boundary, so a longer
// number a user might echo (an amount) is not mistaken for a code.
var codePattern = regexp.MustCompile(`\b\d{` + fmt.Sprintf("%d", codeDigits) + `}\b`)

var _ approvals.Channel = (*Channel)(nil)
