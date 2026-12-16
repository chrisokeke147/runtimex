// Package evidence writes tamper-evident Decision Records.
//
// # Why this is a product and not a log
//
// Given a RuntimeX decision, an enterprise must be able to answer: who
// authorized this AI action, under what policy, with what constraints, and can
// we prove the record was not altered. A log file answers the first three and
// not the fourth, and the fourth is the one that matters in a dispute, an
// audit, or an incident.
//
// Each record carries its position in a per-tenant chain and the hash of the
// record before it. Altering, removing, or reordering any record breaks every
// hash after it, and the break is detectable by anyone holding the file — no
// access to RuntimeX required.
//
// # Security boundary
//
//   - Records are append-only. The writer offers no update or delete.
//   - A record is durably written before the action it authorizes is allowed to
//     execute. Evidence that is written afterwards is evidence that a crash can
//     lose exactly when it matters most.
//   - Chains are per tenant, so one tenant's volume cannot affect another
//     tenant's verifiability, and one tenant can be handed its own chain
//     without exposing anyone else's.
//   - Records reference parameters by hash. No parameter values are written
//     here, so shipping evidence off-box cannot leak content.
//
// # Independent verification
//
// Verify recomputes the chain from the file alone, using its own encoding of
// the record. It shares no code path with the writer beyond the canonical
// encoder itself, so a verification pass is a real check rather than the writer
// agreeing with itself.
package evidence

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"sync"
	"time"

	"github.com/chrisokeke147/runtimex/internal/core/decision"
	"github.com/chrisokeke147/runtimex/internal/core/principal"
)

// GenesisHash is the PrevHash of the first record in any chain.
//
// A fixed, non-empty value means the first record is bound to the start of the
// chain: an attacker cannot delete records 1..n and present record n+1 as the
// genesis, because its PrevHash would have to equal this constant.
const GenesisHash = "0000000000000000000000000000000000000000000000000000000000000000"

// Record is one decision as persisted.
//
// Field names and order are part of the on-disk contract: the canonical
// encoding used for hashing is derived from them, so renaming a field
// invalidates every existing chain.
type Record struct {
	Sequence uint64 `json:"sequence"`
	Tenant   string `json:"tenant"`

	DecisionID string `json:"decision_id"`
	ContractID string `json:"contract_id"`

	// WHO
	AgentID      string `json:"agent_id"`
	AgentName    string `json:"agent_name"`
	AgentVersion string `json:"agent_version"`
	SubjectID    string `json:"subject_id,omitempty"`
	SubjectRole  string `json:"subject_role,omitempty"`
	Assertion    string `json:"assertion_source"`

	// WHAT
	ToolName       string `json:"tool_name"`
	Operation      string `json:"operation"`
	Resource       string `json:"resource,omitempty"`
	ParametersHash string `json:"parameters_hash"`

	// WHY
	Verdict     string   `json:"verdict"`
	RiskScore   int      `json:"risk_score"`
	RiskBand    string   `json:"risk_band"`
	ReasonCodes []string `json:"reason_codes"`
	Policy      string   `json:"policy,omitempty"`
	Obligations []string `json:"obligations,omitempty"`

	// WHEN
	DecidedAt string `json:"decided_at"`
	ExpiresAt string `json:"expires_at,omitempty"`
	Nonce     string `json:"nonce"`

	// WHERE
	Environment string `json:"environment,omitempty"`
	Destination string `json:"destination,omitempty"`

	// PROOF
	PolicyBundle  string `json:"policy_bundle"`
	EngineVersion string `json:"engine_version"`
	PrevHash      string `json:"prev_hash"`
	Hash          string `json:"hash"`

	EvaluatedMicros int64 `json:"evaluated_micros"`
}

// canonicalBytes is the exact byte sequence a record's hash covers.
//
// A hand-rolled, length-prefixed encoding is used rather than JSON marshalling
// because the hash must not depend on a library's field ordering, escaping
// choices, or version. Length prefixes stop adjacent fields being rearranged
// into a collision: without them, tenant "ab" + agent "c" and tenant "a" +
// agent "bc" would hash identically.
//
// Hash is excluded, since it is the output. PrevHash is included, which is what
// links the chain.
func (r Record) canonicalBytes() []byte {
	var b bytes.Buffer
	w := func(s string) {
		fmt.Fprintf(&b, "%d:", len(s))
		b.WriteString(s)
	}
	wn := func(n int64) { fmt.Fprintf(&b, "#%d;", n) }

	b.WriteString("runtimex-evidence/v1\n")
	// Formatted as uint64 directly: identical bytes to the historical int64
	// encoding for every sequence below 2^63, without wrapping negative above it.
	fmt.Fprintf(&b, "#%d;", r.Sequence)
	w(r.Tenant)
	w(r.DecisionID)
	w(r.ContractID)
	w(r.AgentID)
	w(r.AgentName)
	w(r.AgentVersion)
	w(r.SubjectID)
	w(r.SubjectRole)
	w(r.Assertion)
	w(r.ToolName)
	w(r.Operation)
	w(r.Resource)
	w(r.ParametersHash)
	w(r.Verdict)
	wn(int64(r.RiskScore))
	w(r.RiskBand)
	wn(int64(len(r.ReasonCodes)))
	for _, c := range r.ReasonCodes {
		w(c)
	}
	w(r.Policy)
	wn(int64(len(r.Obligations)))
	for _, o := range r.Obligations {
		w(o)
	}
	w(r.DecidedAt)
	w(r.ExpiresAt)
	w(r.Nonce)
	w(r.Environment)
	w(r.Destination)
	w(r.PolicyBundle)
	w(r.EngineVersion)
	w(r.PrevHash)
	return b.Bytes()
}

// ComputeHash derives the record's hash from its canonical form.
func (r Record) ComputeHash() string {
	sum := sha256.Sum256(r.canonicalBytes())
	return hex.EncodeToString(sum[:])
}

// FromDecision converts a domain decision into a persistable record.
//
// Everything sensitive is reduced to a hash or a code on the way through, so a
// Record is safe to ship to a control plane that holds no content.
func FromDecision(d decision.Decision) Record {
	r := Record{
		Tenant:          string(d.Tenant),
		DecisionID:      d.ID,
		ContractID:      string(d.ContractID),
		AgentID:         string(d.Principal.Agent.ID),
		AgentName:       d.Principal.Agent.Name,
		AgentVersion:    d.Principal.Agent.Version,
		Assertion:       string(d.Principal.AssertionSource),
		ToolName:        d.ToolName,
		Operation:       d.Operation,
		Resource:        d.Resource.String(),
		ParametersHash:  d.ParametersHash,
		Verdict:         string(d.Verdict),
		RiskScore:       d.Risk.Score,
		RiskBand:        string(d.Risk.Band),
		Policy:          policyOf(d),
		DecidedAt:       d.DecidedAt.UTC().Format(time.RFC3339Nano),
		Nonce:           d.Nonce,
		Environment:     d.Environment,
		Destination:     d.Destination,
		PolicyBundle:    d.Proof.PolicyBundleDigest,
		EngineVersion:   d.Proof.EngineVersion,
		EvaluatedMicros: d.EvaluatedIn.Microseconds(),
	}
	if !d.ContractExpiresAt.IsZero() {
		r.ExpiresAt = d.ContractExpiresAt.UTC().Format(time.RFC3339Nano)
	}
	if d.Principal.Subject != nil {
		r.SubjectID = string(d.Principal.Subject.ID)
		// The role is recorded only when RuntimeX verified it. Persisting an
		// agent-claimed role beside a verified one would make the evidence
		// ambiguous about which is which.
		if role, ok := d.Principal.TrustedSubjectRole(); ok {
			r.SubjectRole = role
		}
	}
	for _, rs := range d.Reasons {
		r.ReasonCodes = append(r.ReasonCodes, string(rs.Code))
	}
	for _, o := range d.Obligations {
		r.Obligations = append(r.Obligations, string(o.Kind))
	}
	return r
}

func policyOf(d decision.Decision) string {
	for _, rs := range d.Reasons {
		if rs.Policy != "" {
			return rs.Policy
		}
	}
	return ""
}

// Writer appends records to a per-tenant chain, backed by a durable log.
type Writer struct {
	mu   sync.Mutex
	f    *os.File
	tips map[principal.TenantID]tip
}

type tip struct {
	seq  uint64
	hash string
}

// Open opens or creates a chain log and recovers the per-tenant chain tips.
//
// Recovery replays the whole file and verifies it. A writer that appended to a
// broken chain would produce records that look valid going forward while hiding
// the break, so a corrupt log is refused at startup rather than extended.
func Open(path string) (*Writer, error) {
	existing, err := ReadFile(path)
	if err != nil && !os.IsNotExist(err) {
		return nil, err
	}
	if len(existing) > 0 {
		if err := Verify(existing); err != nil {
			return nil, fmt.Errorf("evidence: refusing to append to a broken chain: %w", err)
		}
	}

	f, err := os.OpenFile(filepath.Clean(path), os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
	if err != nil {
		return nil, fmt.Errorf("evidence: cannot open log: %w", err)
	}
	w := &Writer{f: f, tips: make(map[principal.TenantID]tip)}
	for _, r := range existing {
		t := principal.TenantID(r.Tenant)
		if r.Sequence > w.tips[t].seq {
			w.tips[t] = tip{seq: r.Sequence, hash: r.Hash}
		}
	}
	return w, nil
}

// Append writes a decision to its tenant's chain and returns the stored record.
//
// The write is flushed to disk before returning, so a caller that only permits
// execution after Append succeeds cannot execute an action whose evidence was
// lost to a crash.
func (w *Writer) Append(d decision.Decision) (Record, error) {
	if err := d.Validate(); err != nil {
		return Record{}, fmt.Errorf("evidence: refusing to record an invalid decision: %w", err)
	}

	w.mu.Lock()
	defer w.mu.Unlock()

	t := w.tips[d.Tenant]
	rec := FromDecision(d)
	rec.Sequence = t.seq + 1
	rec.PrevHash = t.hash
	if rec.PrevHash == "" {
		rec.PrevHash = GenesisHash
	}
	rec.Hash = rec.ComputeHash()

	line, err := json.Marshal(rec)
	if err != nil {
		return Record{}, fmt.Errorf("evidence: cannot encode record: %w", err)
	}
	if _, err := w.f.Write(append(line, '\n')); err != nil {
		return Record{}, fmt.Errorf("evidence: cannot write record: %w", err)
	}
	if err := w.f.Sync(); err != nil {
		return Record{}, fmt.Errorf("evidence: cannot flush record: %w", err)
	}

	w.tips[d.Tenant] = tip{seq: rec.Sequence, hash: rec.Hash}
	return rec, nil
}

// Close releases the log file.
func (w *Writer) Close() error {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.f.Close()
}

// ReadFile loads every record from a chain log.
func ReadFile(path string) ([]Record, error) {
	f, err := os.Open(filepath.Clean(path))
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return Read(f)
}

// Read loads records from a stream.
func Read(r io.Reader) ([]Record, error) {
	var out []Record
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 0, 64*1024), 4*1024*1024)
	line := 0
	for sc.Scan() {
		line++
		b := bytes.TrimSpace(sc.Bytes())
		if len(b) == 0 {
			continue
		}
		var rec Record
		if err := json.Unmarshal(b, &rec); err != nil {
			return nil, fmt.Errorf("evidence: line %d is not a valid record: %w", line, err)
		}
		out = append(out, rec)
	}
	if err := sc.Err(); err != nil {
		return nil, fmt.Errorf("evidence: cannot read log: %w", err)
	}
	return out, nil
}

// VerificationError describes exactly how a chain failed.
//
// The specifics matter operationally: "record 41 was altered" and "record 41
// was removed" call for different responses.
type VerificationError struct {
	Tenant   string
	Sequence uint64
	Problem  string
}

func (e *VerificationError) Error() string {
	return fmt.Sprintf("evidence: tenant %s sequence %d: %s", e.Tenant, e.Sequence, e.Problem)
}

// Verify recomputes every chain in a set of records.
//
// It checks three things independently, because each catches a different
// attack: each record's own hash (alteration), each record's link to its
// predecessor (reordering and substitution), and the sequence numbering
// (deletion and insertion).
func Verify(records []Record) error {
	byTenant := map[string][]Record{}
	for _, r := range records {
		byTenant[r.Tenant] = append(byTenant[r.Tenant], r)
	}

	tenants := make([]string, 0, len(byTenant))
	for t := range byTenant {
		tenants = append(tenants, t)
	}
	sort.Strings(tenants)

	for _, t := range tenants {
		rs := byTenant[t]
		sort.SliceStable(rs, func(i, j int) bool { return rs[i].Sequence < rs[j].Sequence })

		prev := GenesisHash
		var expected uint64 = 1
		for _, r := range rs {
			if r.Sequence != expected {
				return &VerificationError{
					Tenant:   t,
					Sequence: r.Sequence,
					Problem: fmt.Sprintf("sequence gap: expected %d, found %d (records were removed or inserted)",
						expected, r.Sequence),
				}
			}
			if r.PrevHash != prev {
				return &VerificationError{
					Tenant:   t,
					Sequence: r.Sequence,
					Problem: fmt.Sprintf("broken link: prev_hash %s does not match the previous record's hash %s",
						shortHash(r.PrevHash), shortHash(prev)),
				}
			}
			if got := r.ComputeHash(); got != r.Hash {
				return &VerificationError{
					Tenant:   t,
					Sequence: r.Sequence,
					Problem: fmt.Sprintf("record was altered: stored hash %s, recomputed %s",
						shortHash(r.Hash), shortHash(got)),
				}
			}
			prev = r.Hash
			expected++
		}
	}
	return nil
}

// VerifyFile verifies a chain log on disk.
func VerifyFile(path string) (int, error) {
	records, err := ReadFile(path)
	if err != nil {
		return 0, err
	}
	return len(records), Verify(records)
}

func shortHash(h string) string {
	if len(h) <= 12 {
		return h
	}
	return h[:12]
}
