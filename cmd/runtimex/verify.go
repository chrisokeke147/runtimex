package main

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"sort"

	"github.com/runtimex/runtimex/internal/enforcement/evidence"
)

// cmdVerify independently verifies a decision evidence chain.
//
// # Why this reimplements the hash
//
// The point of verification is to answer "was this record altered" without
// trusting the system that wrote it. If the verifier called the writer's own
// hashing code, a bug or a backdoor in that code would be invisible: the writer
// would simply agree with itself.
//
// So this command recomputes the chain from the file using its own encoding of
// the record, derived independently from the documented on-disk format. A test
// asserts the two implementations agree on real records; if they ever diverge,
// that is exactly the signal a verifier exists to produce.
func cmdVerify(args []string, out io.Writer) error {
	fs := newFlagSet("verify", out)
	path := fs.String("evidence", "runtimex-evidence.log", "path to the evidence chain log")
	quiet := fs.Bool("quiet", false, "print only the result")
	if err := fs.Parse(args); err != nil {
		return err
	}

	f, err := os.Open(*path)
	if err != nil {
		return fmt.Errorf("cannot open evidence log: %w", err)
	}
	defer f.Close()

	records, err := readRecords(f)
	if err != nil {
		return err
	}
	if len(records) == 0 {
		fmt.Fprintf(out, "evidence chain is empty (%s)\n", *path)
		return nil
	}

	tenants, err := verifyChains(records)
	if err != nil {
		fmt.Fprintf(out, "VERIFICATION FAILED: %v\n", err)
		return fmt.Errorf("evidence chain is not intact")
	}

	if !*quiet {
		names := make([]string, 0, len(tenants))
		for t := range tenants {
			names = append(names, t)
		}
		sort.Strings(names)
		for _, t := range names {
			fmt.Fprintf(out, "tenant %-16s records %-6d head %s\n",
				t, tenants[t].count, tenants[t].head[:16])
		}
	}
	fmt.Fprintf(out, "OK: %d record(s) across %d tenant(s); every hash and link verified\n",
		len(records), len(tenants))
	return nil
}

// verifiedRecord mirrors the documented on-disk format.
//
// It is declared here rather than imported so the verifier does not inherit the
// writer's view of what a record is.
type verifiedRecord struct {
	Sequence uint64 `json:"sequence"`
	Tenant   string `json:"tenant"`

	DecisionID string `json:"decision_id"`
	ContractID string `json:"contract_id"`

	AgentID      string `json:"agent_id"`
	AgentName    string `json:"agent_name"`
	AgentVersion string `json:"agent_version"`
	SubjectID    string `json:"subject_id"`
	SubjectRole  string `json:"subject_role"`
	Assertion    string `json:"assertion_source"`

	ToolName       string `json:"tool_name"`
	Operation      string `json:"operation"`
	Resource       string `json:"resource"`
	ParametersHash string `json:"parameters_hash"`

	Verdict     string   `json:"verdict"`
	RiskScore   int      `json:"risk_score"`
	RiskBand    string   `json:"risk_band"`
	ReasonCodes []string `json:"reason_codes"`
	Policy      string   `json:"policy"`
	Obligations []string `json:"obligations"`

	DecidedAt string `json:"decided_at"`
	ExpiresAt string `json:"expires_at"`
	Nonce     string `json:"nonce"`

	Environment string `json:"environment"`
	Destination string `json:"destination"`

	PolicyBundle  string `json:"policy_bundle"`
	EngineVersion string `json:"engine_version"`
	PrevHash      string `json:"prev_hash"`
	Hash          string `json:"hash"`
}

// recomputeHash is an independent implementation of the documented canonical
// encoding: a header, then every field length-prefixed in a fixed order, with
// the record's own hash excluded and prev_hash included.
func (r verifiedRecord) recomputeHash() string {
	var b bytes.Buffer
	b.WriteString("runtimex-evidence/v1\n")

	field := func(s string) {
		b.WriteString(fmt.Sprintf("%d:", len(s)))
		b.WriteString(s)
	}
	number := func(n int64) {
		b.WriteString(fmt.Sprintf("#%d;", n))
	}

	number(int64(r.Sequence))
	for _, s := range []string{
		r.Tenant, r.DecisionID, r.ContractID,
		r.AgentID, r.AgentName, r.AgentVersion, r.SubjectID, r.SubjectRole, r.Assertion,
		r.ToolName, r.Operation, r.Resource, r.ParametersHash,
		r.Verdict,
	} {
		field(s)
	}
	number(int64(r.RiskScore))
	field(r.RiskBand)
	number(int64(len(r.ReasonCodes)))
	for _, c := range r.ReasonCodes {
		field(c)
	}
	field(r.Policy)
	number(int64(len(r.Obligations)))
	for _, o := range r.Obligations {
		field(o)
	}
	for _, s := range []string{
		r.DecidedAt, r.ExpiresAt, r.Nonce,
		r.Environment, r.Destination,
		r.PolicyBundle, r.EngineVersion, r.PrevHash,
	} {
		field(s)
	}

	sum := sha256.Sum256(b.Bytes())
	return hex.EncodeToString(sum[:])
}

func readRecords(r io.Reader) ([]verifiedRecord, error) {
	var out []verifiedRecord
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 0, 64*1024), 4*1024*1024)
	line := 0
	for sc.Scan() {
		line++
		raw := bytes.TrimSpace(sc.Bytes())
		if len(raw) == 0 {
			continue
		}
		var rec verifiedRecord
		if err := json.Unmarshal(raw, &rec); err != nil {
			return nil, fmt.Errorf("line %d is not a valid record: %w", line, err)
		}
		out = append(out, rec)
	}
	if err := sc.Err(); err != nil {
		return nil, fmt.Errorf("cannot read evidence log: %w", err)
	}
	return out, nil
}

type chainSummary struct {
	count int
	head  string
}

// verifyChains checks sequence continuity, chain linkage, and per-record
// integrity for every tenant.
func verifyChains(records []verifiedRecord) (map[string]chainSummary, error) {
	byTenant := map[string][]verifiedRecord{}
	for _, r := range records {
		byTenant[r.Tenant] = append(byTenant[r.Tenant], r)
	}

	summaries := make(map[string]chainSummary, len(byTenant))
	tenants := make([]string, 0, len(byTenant))
	for t := range byTenant {
		tenants = append(tenants, t)
	}
	sort.Strings(tenants)

	for _, t := range tenants {
		rs := byTenant[t]
		sort.SliceStable(rs, func(i, j int) bool { return rs[i].Sequence < rs[j].Sequence })

		prev := evidence.GenesisHash
		var expected uint64 = 1
		for _, r := range rs {
			if r.Sequence != expected {
				return nil, fmt.Errorf(
					"tenant %s: expected sequence %d but found %d (records removed or inserted)",
					t, expected, r.Sequence)
			}
			if r.PrevHash != prev {
				return nil, fmt.Errorf(
					"tenant %s sequence %d: prev_hash does not match the previous record (chain reordered or substituted)",
					t, r.Sequence)
			}
			if got := r.recomputeHash(); got != r.Hash {
				return nil, fmt.Errorf(
					"tenant %s sequence %d: record was altered (stored %s, recomputed %s)",
					t, r.Sequence, r.Hash[:16], got[:16])
			}
			prev = r.Hash
			expected++
		}
		summaries[t] = chainSummary{count: len(rs), head: prev}
	}
	return summaries, nil
}
