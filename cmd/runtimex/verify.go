package main

import (
	"bufio"
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"

	"github.com/chrisokeke147/runtimex/internal/enforcement/evidence"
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
	anchorsPath := fs.String("anchors", "", "optional anchor file to check the chain against")
	anchorKeyPath := fs.String("anchor-key", "", "optional Ed25519 public key (hex) to verify anchor signatures")
	quiet := fs.Bool("quiet", false, "print only the result")
	if err := fs.Parse(args); err != nil {
		return err
	}

	f, err := os.Open(filepath.Clean(*path))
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
	if *anchorsPath != "" {
		anchors, err := readAnchors(*anchorsPath)
		if err != nil {
			return err
		}
		if err := verifyAgainstAnchors(records, anchors); err != nil {
			fmt.Fprintf(out, "ANCHOR VERIFICATION FAILED: %v\n", err)
			return fmt.Errorf("evidence chain diverges from its anchors")
		}
		if *anchorKeyPath != "" {
			pub, err := loadAnchorPublicKey(*anchorKeyPath)
			if err != nil {
				return err
			}
			if err := verifyAnchorSignatures(anchors, pub); err != nil {
				fmt.Fprintf(out, "ANCHOR SIGNATURE VERIFICATION FAILED: %v\n", err)
				return fmt.Errorf("anchor signatures did not verify")
			}
			if !*quiet {
				fmt.Fprintf(out, "verified signatures on %d anchor(s) with key in %s\n", len(anchors), *anchorKeyPath)
			}
		}
		if !*quiet {
			fmt.Fprintf(out, "checked against %d anchor(s) in %s\n", len(anchors), *anchorsPath)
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

	// uint64 formatted directly; must match the writer byte for byte.
	b.WriteString(fmt.Sprintf("#%d;", r.Sequence))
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

// anchorRecord mirrors the anchor on-disk format, declared here so the verifier
// does not inherit the producer's encoding.
type anchorRecord struct {
	Tenant     string `json:"tenant"`
	Sequence   uint64 `json:"sequence"`
	Count      int    `json:"count"`
	Head       string `json:"head"`
	MerkleRoot string `json:"merkle_root"`
	AnchoredAt string `json:"anchored_at"`

	KeyID     string `json:"key_id,omitempty"`
	Signature string `json:"signature,omitempty"`
}

// signingBytes recomputes the canonical bytes an anchor signature covers, from
// this file's own implementation rather than the producer's, so signature
// verification does not trust the code that produced the signature. It must
// match evidence.Anchor.SigningBytes byte for byte; a test asserts it does.
func (a anchorRecord) signingBytes() []byte {
	var b bytes.Buffer
	b.WriteString("rtx-anchor-v1\n")
	writeLenField(&b, a.Tenant)
	writeLenUint(&b, a.Sequence)
	count := uint64(0) // a negative count can only be forged; encode as 0 so its signature fails
	if a.Count > 0 {
		count = uint64(a.Count)
	}
	writeLenUint(&b, count)
	writeLenField(&b, a.Head)
	writeLenField(&b, a.MerkleRoot)
	writeLenField(&b, a.AnchoredAt)
	return b.Bytes()
}

func writeLenField(b *bytes.Buffer, s string) {
	var n [8]byte
	binary.BigEndian.PutUint64(n[:], uint64(len(s)))
	b.Write(n[:])
	b.WriteString(s)
}

func writeLenUint(b *bytes.Buffer, v uint64) {
	var n [8]byte
	binary.BigEndian.PutUint64(n[:], v)
	b.Write(n[:])
}

// verifyAnchorSignatures independently checks every anchor's Ed25519 signature
// against the trusted public key. This is the check that a full-log-plus-anchor
// rewrite cannot pass: recomputing head and Merkle root is easy for whoever
// owns the files, but forging a signature without the private key is not.
func verifyAnchorSignatures(anchors []anchorRecord, pub ed25519.PublicKey) error {
	for _, a := range anchors {
		if a.Signature == "" {
			return fmt.Errorf("tenant %s sequence %d: anchor is unsigned but a verification key was supplied",
				a.Tenant, a.Sequence)
		}
		sig, err := hex.DecodeString(a.Signature)
		if err != nil {
			return fmt.Errorf("tenant %s sequence %d: signature is not hex: %w", a.Tenant, a.Sequence, err)
		}
		if !ed25519.Verify(pub, a.signingBytes(), sig) {
			return fmt.Errorf("tenant %s sequence %d: anchor signature verification failed", a.Tenant, a.Sequence)
		}
	}
	return nil
}

func readAnchors(path string) ([]anchorRecord, error) {
	f, err := os.Open(filepath.Clean(path))
	if err != nil {
		return nil, fmt.Errorf("cannot open anchor file: %w", err)
	}
	defer f.Close()

	var out []anchorRecord
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 0, 64*1024), 1024*1024)
	line := 0
	for sc.Scan() {
		line++
		raw := bytes.TrimSpace(sc.Bytes())
		if len(raw) == 0 {
			continue
		}
		var a anchorRecord
		if err := json.Unmarshal(raw, &a); err != nil {
			return nil, fmt.Errorf("anchor line %d is invalid: %w", line, err)
		}
		out = append(out, a)
	}
	if err := sc.Err(); err != nil {
		return nil, err
	}
	return out, nil
}

// independentMerkleRoot recomputes the Merkle root the same way the producer
// does, but from this file's own implementation, so anchor verification does
// not trust the producer's code. Domain-separated leaves (0x00) and nodes
// (0x01), odd node paired with itself.
func independentMerkleRoot(recordHashes []string) (string, error) {
	if len(recordHashes) == 0 {
		return "", nil
	}
	level := make([][]byte, 0, len(recordHashes))
	for _, h := range recordHashes {
		raw, err := hex.DecodeString(h)
		if err != nil {
			return "", fmt.Errorf("record hash %q is not hex: %w", h, err)
		}
		leaf := sha256.Sum256(append([]byte{0x00}, raw...))
		level = append(level, leaf[:])
	}
	for len(level) > 1 {
		next := make([][]byte, 0, (len(level)+1)/2)
		for i := 0; i < len(level); i += 2 {
			left := level[i]
			right := left
			if i+1 < len(level) {
				right = level[i+1]
			}
			node := sha256.Sum256(append(append([]byte{0x01}, left...), right...))
			next = append(next, node[:])
		}
		level = next
	}
	return hex.EncodeToString(level[0]), nil
}

// verifyAgainstAnchors independently confirms the chain still matches every
// anchor. This catches a full, internally-consistent rewrite of the evidence
// log, which verifyChains alone cannot.
func verifyAgainstAnchors(records []verifiedRecord, anchors []anchorRecord) error {
	byTenant := map[string][]verifiedRecord{}
	for _, r := range records {
		byTenant[r.Tenant] = append(byTenant[r.Tenant], r)
	}
	for t := range byTenant {
		rs := byTenant[t]
		sort.SliceStable(rs, func(i, j int) bool { return rs[i].Sequence < rs[j].Sequence })
		byTenant[t] = rs
	}

	for _, a := range anchors {
		rs := byTenant[a.Tenant]
		if uint64(len(rs)) < a.Sequence {
			return fmt.Errorf("tenant %s: chain has %d records but an anchor commits to sequence %d (records were removed)",
				a.Tenant, len(rs), a.Sequence)
		}
		covered := rs[:a.Sequence]
		hashes := make([]string, len(covered))
		for i, r := range covered {
			hashes[i] = r.Hash
		}
		root, err := independentMerkleRoot(hashes)
		if err != nil {
			return err
		}
		if head := covered[len(covered)-1].Hash; head != a.Head {
			return fmt.Errorf("tenant %s sequence %d: head diverges from anchor (chain %s, anchored %s)",
				a.Tenant, a.Sequence, head[:16], a.Head[:16])
		}
		if root != a.MerkleRoot {
			return fmt.Errorf("tenant %s sequence %d: Merkle root diverges from anchor (chain %s, anchored %s)",
				a.Tenant, a.Sequence, root[:16], a.MerkleRoot[:16])
		}
	}
	return nil
}
