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
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"fmt"
	"math/big"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/chrisokeke147/runtimex/internal/core/decision"
	"github.com/chrisokeke147/runtimex/internal/core/principal"
	"github.com/chrisokeke147/runtimex/internal/enforcement/approvals"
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

// NumberResolver maps an approver to the WhatsApp number RuntimeX will send the
// code to. The number lives server-side (in TRY's case, the phone number that
// anchors identity), never in the request, so an agent cannot redirect the code
// to itself.
//
// subject is the subject the action was requested for, as RuntimeX resolved and
// vouched for it (empty when unverified or absent); approver is a selector from
// the policy, such as "subject:self".
type NumberResolver interface {
	Number(tenant principal.TenantID, subject principal.SubjectID, approver string) (string, bool)
}

// ApproverSelf is the approver selector meaning "the subject the action is for
// confirms it themselves" — the out-of-band self-confirmation pattern.
const ApproverSelf = decision.ApproverSelf

// RolePrefix marks a role approver selector: "role:finance" means any member
// of the tenant's finance role may approve.
const RolePrefix = decision.ApproverRolePrefix

// MaxRecipients bounds how many people one approval request is sent to.
const MaxRecipients = 10

// ContactDirectory is the read side of the identity directory the adapter
// needs. identity.Directory satisfies it structurally, so this adapter never
// imports the directory's storage or its types.
type ContactDirectory interface {
	Contact(tenant principal.TenantID, id principal.SubjectID) (string, bool)
	// RoleContacts lists the contacts of a role's members, excluding the
	// subject the action is for.
	RoleContacts(tenant principal.TenantID, role string, exclude principal.SubjectID) []string
}

// RosterResolver is a NumberResolver that can name several approvers for one
// selector (a role). A resolver that only implements NumberResolver yields at
// most one number per selector.
type RosterResolver interface {
	Numbers(tenant principal.TenantID, subject principal.SubjectID, approver string) []string
}

// numbersOf asks a resolver for every number an approver selector names.
func numbersOf(r NumberResolver, tenant principal.TenantID, subject principal.SubjectID, approver string) []string {
	if r == nil {
		return nil
	}
	if rr, ok := r.(RosterResolver); ok {
		return rr.Numbers(tenant, subject, approver)
	}
	if n, ok := r.Number(tenant, subject, approver); ok {
		return []string{n}
	}
	return nil
}

// DirectoryNumbers resolves "subject:self" to the contact the identity
// directory holds for that subject. This is the production resolver: the
// number is the one registered for the subject, so it is authoritative and
// cannot be influenced by anything in the request.
//
// It resolves nothing else. A role-based approver ("role:finance") needs a
// roster lookup the directory does not yet expose, and guessing would be worse
// than declining: an unresolved approver means no code is sent, so the approval
// can never be granted and the action stays blocked.
type DirectoryNumbers struct{ Dir ContactDirectory }

func (d DirectoryNumbers) Number(tenant principal.TenantID, subject principal.SubjectID, approver string) (string, bool) {
	if d.Dir == nil || approver != ApproverSelf || subject == "" {
		return "", false
	}
	return d.Dir.Contact(tenant, subject)
}

// Numbers resolves "subject:self" to the subject's own contact and
// "role:<name>" to the contacts of that role's members.
//
// Separation of duties: a role roster never includes the subject the action is
// for — excluded both by subject id (in the directory) and by number here, so a
// requester whose phone is also registered to a role member still cannot
// receive a code to approve their own request.
func (d DirectoryNumbers) Numbers(tenant principal.TenantID, subject principal.SubjectID, approver string) []string {
	if d.Dir == nil {
		return nil
	}
	if approver == ApproverSelf {
		if n, ok := d.Number(tenant, subject, approver); ok {
			return []string{n}
		}
		return nil
	}
	role, ok := strings.CutPrefix(approver, RolePrefix)
	if !ok || strings.TrimSpace(role) == "" {
		return nil
	}
	own := ""
	if subject != "" {
		own, _ = d.Dir.Contact(tenant, subject)
	}
	var out []string
	for _, n := range d.Dir.RoleContacts(tenant, role, subject) {
		if own != "" && n == own {
			continue
		}
		out = append(out, n)
	}
	return out
}

// Chain tries resolvers in order and returns the first answer. It lets a
// deployment put the authoritative directory first and a development fallback
// after it, without either knowing about the other.
type Chain []NumberResolver

func (c Chain) Number(tenant principal.TenantID, subject principal.SubjectID, approver string) (string, bool) {
	for _, r := range c {
		if r == nil {
			continue
		}
		if n, ok := r.Number(tenant, subject, approver); ok {
			return n, true
		}
	}
	return "", false
}

// Numbers returns the first non-empty roster any resolver in the chain gives.
func (c Chain) Numbers(tenant principal.TenantID, subject principal.SubjectID, approver string) []string {
	for _, r := range c {
		if ns := numbersOf(r, tenant, subject, approver); len(ns) > 0 {
			return ns
		}
	}
	return nil
}

// e164 is the E.164 shape: a plus, a non-zero leading digit, 7-15 digits in
// total. A resolved value that is not a phone number is refused before any
// message is sent, so a misconfigured directory entry fails loudly rather than
// being handed to the provider.
var e164 = regexp.MustCompile(`^\+[1-9][0-9]{6,14}$`)

// ValidNumber reports whether s is an E.164 phone number.
func ValidNumber(s string) bool { return e164.MatchString(s) }

// MaxAttempts is how many wrong codes a request tolerates before its code is
// destroyed. A six-digit code has only 10^6 values; without a limit, anyone able
// to submit guesses inside the expiry window could simply enumerate them.
const MaxAttempts = 5

// CodeStore holds the state behind delivered codes: a keyed MAC of each code
// (never the code), the number it went to, its expiry, a wrong-attempt count,
// and an index from number to the latest request sent there.
//
// It uses only primitive types so a durable implementation (see
// internal/persistence) satisfies it structurally without importing this
// adapter. Every method's error is treated as fail-closed by the Channel: a code
// that cannot be stored is not sent, and one that cannot be read or consumed
// does not authorize.
type CodeStore interface {
	// Put stores a request's code MAC and points number at the request, so a
	// newer request to the same number supersedes an older one.
	Put(requestID, mac, number string, expiresAt time.Time) error
	Get(requestID string) (mac, number string, expiresAt time.Time, ok bool, err error)
	// RequestFor returns the latest request delivered to number.
	RequestFor(number string) (requestID string, ok bool, err error)
	// Fail records a wrong attempt and returns the new count.
	Fail(requestID string) (attempts int, err error)
	// Consume deletes the code (and the number index, if it still points to
	// this request). consumed reports whether THIS call removed it, which is
	// what makes single use hold under concurrent replies: exactly one wins.
	Consume(requestID string) (consumed bool, err error)
}

// Channel is the WhatsApp approval adapter.
type Channel struct {
	transport Transport
	numbers   NumberResolver
	now       func() time.Time
	codes     CodeStore
	key       []byte // HMAC key for code MACs
}

// Option customises a Channel.
type Option func(*Channel)

// WithClock overrides the clock, for tests.
func WithClock(now func() time.Time) Option { return func(c *Channel) { c.now = now } }

// WithCodeStore replaces the in-memory code store, e.g. with a durable one so an
// approval in flight survives a restart. A durable store is only useful with a
// stable WithCodeKey: codes MACed under a key that is lost on restart can never
// verify again (which fails closed, but wastes the durability).
func WithCodeStore(s CodeStore) Option { return func(c *Channel) { c.codes = s } }

// MinCodeKeyBytes is the shortest code key WithCodeKey accepts.
const MinCodeKeyBytes = 32

// WithCodeKey sets the secret that keys code MACs. Keys shorter than
// MinCodeKeyBytes are ignored and the ephemeral default kept. The key never
// leaves the process: what is stored is HMAC(key, request id, code), which —
// unlike a plain hash of a six-digit code — cannot be brute-forced from a
// stolen database without the key.
func WithCodeKey(key []byte) Option {
	return func(c *Channel) {
		if len(key) >= MinCodeKeyBytes {
			c.key = append([]byte(nil), key...)
		}
	}
}

// New builds a WhatsApp channel. A delivered code expires with its request,
// whose lifetime the policy's approval timeout set — the adapter does not keep a
// separate clock.
//
// By default codes live in memory under a random per-process key, so they do
// not survive a restart: an in-flight approval is then denied by omission, the
// safe direction.
func New(t Transport, numbers NumberResolver, opts ...Option) *Channel {
	c := &Channel{
		transport: t,
		numbers:   numbers,
		now:       time.Now,
		codes:     NewMemoryCodeStore(),
	}
	for _, o := range opts {
		o(c)
	}
	if len(c.key) == 0 {
		c.key = make([]byte, MinCodeKeyBytes)
		if _, err := rand.Read(c.key); err != nil {
			// Without a key no code can be MACed; every Deliver will fail
			// rather than fall back to an unkeyed hash.
			c.key = nil
		}
	}
	return c
}

// Name implements approvals.Channel.
func (c *Channel) Name() string { return ChannelName }

// mac binds a code to its request: a code for one request is worthless for any
// other, and without the key a stored MAC reveals nothing about the code.
func (c *Channel) mac(requestID, code string) (string, error) {
	if len(c.key) == 0 {
		return "", errors.New("whatsapp: no code key available")
	}
	h := hmac.New(sha256.New, c.key)
	h.Write([]byte("rtx-otp-v1"))
	h.Write([]byte{0})
	h.Write([]byte(requestID))
	h.Write([]byte{0})
	h.Write([]byte(code))
	return hex.EncodeToString(h.Sum(nil)), nil
}

// codeSep joins a request id and a recipient index into a per-recipient code
// id. Request ids never contain it (Deliver refuses one that does).
const codeSep = "#"

// Deliver sends each approver their own one-time code.
//
// With a single approver the code is keyed by the request id. With several (a
// role roster) each recipient gets a distinct code keyed by request id and
// position, so a code sent to one approver verifies only when it comes back from
// that approver's number. The first valid reply resolves the request; the
// Manager then has nothing pending, so later replies record nothing.
func (c *Channel) Deliver(ctx context.Context, r approvals.Request) error {
	if strings.Contains(r.ID, codeSep) {
		return fmt.Errorf("whatsapp: request id %q contains a reserved character", r.ID)
	}
	numbers := c.resolveAll(r)
	if len(numbers) == 0 {
		return fmt.Errorf("whatsapp: no number registered for the approver of request %s", r.ID)
	}
	// Validate every recipient before sending to any, so a misconfigured entry
	// fails the whole request rather than half-delivering it.
	for _, n := range numbers {
		if !ValidNumber(n) {
			// Do not echo the value: it came from configuration and may be
			// personal data, and the request id is enough to find the entry.
			return fmt.Errorf("whatsapp: a number registered for request %s is not a valid E.164 number", r.ID)
		}
	}

	delivered := 0
	var lastErr error
	for i, number := range numbers {
		codeID := r.ID
		if len(numbers) > 1 {
			codeID = r.ID + codeSep + strconv.Itoa(i)
		}
		if err := c.deliverOne(ctx, r, codeID, number); err != nil {
			lastErr = err
			continue
		}
		delivered++
	}
	if delivered == 0 {
		return lastErr
	}
	return nil
}

func (c *Channel) deliverOne(ctx context.Context, r approvals.Request, codeID, number string) error {
	code, err := generateCode()
	if err != nil {
		return err
	}
	mac, err := c.mac(codeID, code)
	if err != nil {
		return err
	}
	// Store before sending: a code that reached the approver but was never
	// recorded could never be verified.
	if err := c.codes.Put(codeID, mac, number, r.ExpiresAt); err != nil {
		return fmt.Errorf("whatsapp: cannot record the code for request %s: %w", r.ID, err)
	}
	body := fmt.Sprintf("RuntimeX approval required: %s\nReply with code %s to approve. It expires shortly. If you did not request this, ignore this message.",
		r.Summary, code)
	if err := c.transport.Send(ctx, number, body); err != nil {
		_, _ = c.codes.Consume(codeID) // nothing was delivered; do not leave a live code
		return err
	}
	return nil
}

// resolveAll collects every recipient the request's approver selectors name,
// in order, without duplicates, capped at MaxRecipients.
//
// "subject:self" resolves to the subject's own registered number; "role:<name>"
// to that role's members (never including the requester).
func (c *Channel) resolveAll(r approvals.Request) []string {
	seen := map[string]bool{}
	var out []string
	for _, a := range r.Approvers {
		for _, n := range numbersOf(c.numbers, r.Tenant, r.Subject, a) {
			if n == "" || seen[n] {
				continue
			}
			seen[n] = true
			out = append(out, n)
			if len(out) == MaxRecipients {
				return out
			}
		}
	}
	return out
}

// Verify checks a code a subject replied with and returns an approvals.Decision.
//
// A correct, unexpired code yields an authorized approval exactly once. Anything
// else — wrong code, expired, unknown request, reuse, a lost race, or a storage
// failure — yields an unauthorized response, which the Manager refuses to
// record. The MAC comparison is constant time; MaxAttempts wrong codes destroy
// the code, so guessing is bounded.
func (c *Channel) Verify(requestID, code, responder string) approvals.Decision {
	deny := approvals.Decision{Approved: true, Responder: responder, Authorized: false}

	stored, _, expiresAt, ok, err := c.codes.Get(requestID)
	if err != nil || !ok {
		return deny
	}
	if !c.now().Before(expiresAt) {
		_, _ = c.codes.Consume(requestID)
		return deny
	}

	got, err := c.mac(requestID, strings.TrimSpace(code))
	if err != nil {
		return deny
	}
	if subtle.ConstantTimeCompare([]byte(got), []byte(stored)) != 1 {
		if n, err := c.codes.Fail(requestID); err != nil || n >= MaxAttempts {
			_, _ = c.codes.Consume(requestID)
		}
		return deny
	}

	// Correct code: authorize only if this call is the one that consumed it.
	consumed, err := c.codes.Consume(requestID)
	if err != nil || !consumed {
		return deny
	}
	return approvals.Decision{Approved: true, Responder: responder, Authorized: true}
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
// no pending request at all (or it cannot be read), so a stray inbound message
// is a no-op rather than an error. Normalisation strips a leading "whatsapp:"
// the provider may add.
func (c *Channel) VerifyInbound(fromNumber, code string) (requestID string, d approvals.Decision, matched bool) {
	fromNumber = strings.TrimPrefix(fromNumber, "whatsapp:")

	codeID, ok, err := c.codes.RequestFor(fromNumber)
	if err != nil || !ok {
		return "", approvals.Decision{}, false
	}
	// A per-recipient code id carries the request id before the separator;
	// the Manager resolves the request, the code check uses the full id.
	requestID, _, _ = strings.Cut(codeID, codeSep)
	return requestID, c.Verify(codeID, extractCode(code), fromNumber), true
}

// MemoryCodeStore is the default, in-process CodeStore.
type MemoryCodeStore struct {
	mu    sync.Mutex
	codes map[string]memCode
	byNum map[string]string
}

type memCode struct {
	mac       string
	number    string
	expiresAt time.Time
	attempts  int
}

// NewMemoryCodeStore builds an empty in-memory code store.
func NewMemoryCodeStore() *MemoryCodeStore {
	return &MemoryCodeStore{codes: map[string]memCode{}, byNum: map[string]string{}}
}

func (m *MemoryCodeStore) Put(requestID, mac, number string, expiresAt time.Time) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.codes[requestID] = memCode{mac: mac, number: number, expiresAt: expiresAt}
	m.byNum[number] = requestID
	return nil
}

func (m *MemoryCodeStore) Get(requestID string) (string, string, time.Time, bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	e, ok := m.codes[requestID]
	return e.mac, e.number, e.expiresAt, ok, nil
}

func (m *MemoryCodeStore) RequestFor(number string) (string, bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	id, ok := m.byNum[number]
	return id, ok, nil
}

func (m *MemoryCodeStore) Fail(requestID string) (int, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	e, ok := m.codes[requestID]
	if !ok {
		return MaxAttempts, nil
	}
	e.attempts++
	m.codes[requestID] = e
	return e.attempts, nil
}

func (m *MemoryCodeStore) Consume(requestID string) (bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	e, ok := m.codes[requestID]
	if !ok {
		return false, nil
	}
	if m.byNum[e.number] == requestID {
		delete(m.byNum, e.number)
	}
	delete(m.codes, requestID)
	return true, nil
}

var _ CodeStore = (*MemoryCodeStore)(nil)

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
