package evidence

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"time"
)

// The chain in evidence.go is tamper-*evident*: altering a record breaks every
// hash after it. But a party who controls the log file for its whole life can
// rewrite every record and recompute every hash, and the internal check passes.
// Anchoring closes that gap. Periodically, each tenant's chain head and a Merkle
// root over its records are published to a *separate* sink. A later rewrite of
// the evidence log then no longer matches the anchor, and the mismatch is
// detectable by anyone holding both.
//
// The guarantee is only as strong as the sink. A FileAnchorer on the same host
// an attacker already controls buys little; the point of the Anchorer interface
// is that production points it at somewhere the operator cannot quietly rewrite
// — S3 Object Lock (WORM), an external timestamping authority, or a counterparty
// — while the mechanism, the format, and the verification are identical.

// Anchor is an external commitment to the state of one tenant's chain at a
// point in time.
//
// KeyID and Signature are populated only when the anchor is signed. Signing
// closes the last gap the plain anchor leaves open: an attacker who controls
// both the evidence log and the anchor file can rewrite both consistently —
// recompute the head and Merkle root, republish the anchor, and a structural
// check passes. A signature made with a key the data plane never holds cannot
// be forged that way, so a rewrite is detectable even when the attacker owns
// every file on the host.
type Anchor struct {
	Tenant     string `json:"tenant"`
	Sequence   uint64 `json:"sequence"`    // the highest sequence covered
	Count      int    `json:"count"`       // records covered (== sequence for an intact chain)
	Head       string `json:"head"`        // the chain head hash at Sequence
	MerkleRoot string `json:"merkle_root"` // root over record hashes 1..Sequence
	AnchoredAt string `json:"anchored_at"` // RFC3339Nano, UTC

	KeyID     string `json:"key_id,omitempty"`    // identifies the signing key
	Signature string `json:"signature,omitempty"` // hex Ed25519 over SigningBytes
}

// SigningBytes is the canonical, deterministic byte form an anchor's signature
// covers. It is length-prefixed rather than JSON so the encoding cannot vary
// with map ordering or whitespace, and it deliberately excludes KeyID and
// Signature — a signature never signs itself, and the key id only names the key
// a verifier must already trust out of band.
func (a Anchor) SigningBytes() []byte {
	var b bytes.Buffer
	b.WriteString("rtx-anchor-v1\n")
	writeField(&b, a.Tenant)
	writeUint(&b, a.Sequence)
	writeUint(&b, nonNegative(a.Count))
	writeField(&b, a.Head)
	writeField(&b, a.MerkleRoot)
	writeField(&b, a.AnchoredAt)
	return b.Bytes()
}

// writeField appends a length-prefixed string. The length prefix is what stops
// two different field splits ("ab"+"c" vs "a"+"bc") from encoding identically.
func writeField(b *bytes.Buffer, s string) {
	var n [8]byte
	binary.BigEndian.PutUint64(n[:], uint64(len(s)))
	b.Write(n[:])
	b.WriteString(s)
}

// nonNegative converts a count for encoding. ComputeAnchors only produces
// counts from len(), so a negative one can only come from a forged anchor file;
// it encodes as 0, and that anchor's signature then fails to verify.
func nonNegative(n int) uint64 {
	if n < 0 {
		return 0
	}
	return uint64(n)
}

func writeUint(b *bytes.Buffer, v uint64) {
	var n [8]byte
	binary.BigEndian.PutUint64(n[:], v)
	b.Write(n[:])
}

// SignAnchors signs each anchor in place with an Ed25519 key, tagging it with
// keyID. The private key is a control-plane secret; it must never live in the
// data plane, or the separation the signature buys is lost.
func SignAnchors(anchors []Anchor, priv ed25519.PrivateKey, keyID string) error {
	if len(priv) != ed25519.PrivateKeySize {
		return fmt.Errorf("evidence: invalid signing key size %d", len(priv))
	}
	if keyID == "" {
		return fmt.Errorf("evidence: a key id is required when signing anchors")
	}
	for i := range anchors {
		anchors[i].KeyID = keyID
		sig := ed25519.Sign(priv, anchors[i].SigningBytes())
		anchors[i].Signature = hex.EncodeToString(sig)
	}
	return nil
}

// VerifySignature checks one anchor's signature against a public key. An
// unsigned anchor fails when a key is supplied: a verifier that asked for
// signatures must not silently accept their absence.
func (a Anchor) VerifySignature(pub ed25519.PublicKey) error {
	if a.Signature == "" {
		return fmt.Errorf("evidence: tenant %s sequence %d: anchor is unsigned but a verification key was supplied", a.Tenant, a.Sequence)
	}
	sig, err := hex.DecodeString(a.Signature)
	if err != nil {
		return fmt.Errorf("evidence: tenant %s sequence %d: signature is not hex: %w", a.Tenant, a.Sequence, err)
	}
	if !ed25519.Verify(pub, a.SigningBytes(), sig) {
		return fmt.Errorf("evidence: tenant %s sequence %d: anchor signature verification failed", a.Tenant, a.Sequence)
	}
	return nil
}

// merkleRoot computes a domain-separated Merkle root over the ordered record
// hashes. Domain separation (distinct leaf and node prefixes) prevents a
// second-preimage attack that passes an internal node off as a leaf.
//
// The chain head already commits to every prior record, so the head alone would
// detect a rewrite. The Merkle root is published alongside it because it enables
// compact inclusion proofs later — proving one decision is in an anchored set
// without revealing the others — which is exactly what an auditor or a
// counterparty asks for.
func merkleRoot(recordHashes []string) (string, error) {
	if len(recordHashes) == 0 {
		return "", nil
	}
	level := make([][]byte, 0, len(recordHashes))
	for _, h := range recordHashes {
		raw, err := hex.DecodeString(h)
		if err != nil {
			return "", fmt.Errorf("evidence: record hash %q is not hex: %w", h, err)
		}
		leaf := sha256.Sum256(append([]byte{0x00}, raw...))
		level = append(level, leaf[:])
	}
	for len(level) > 1 {
		next := make([][]byte, 0, (len(level)+1)/2)
		for i := 0; i < len(level); i += 2 {
			left := level[i]
			right := left // odd node is paired with itself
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

// ComputeAnchors derives one anchor per tenant from a set of records.
//
// It requires the chain to be internally intact first: anchoring a broken chain
// would publish a commitment to already-corrupt data.
func ComputeAnchors(records []Record, now time.Time) ([]Anchor, error) {
	if err := Verify(records); err != nil {
		return nil, fmt.Errorf("evidence: refusing to anchor a broken chain: %w", err)
	}

	byTenant := map[string][]Record{}
	for _, r := range records {
		byTenant[r.Tenant] = append(byTenant[r.Tenant], r)
	}
	tenants := make([]string, 0, len(byTenant))
	for t := range byTenant {
		tenants = append(tenants, t)
	}
	sort.Strings(tenants)

	ts := now.UTC().Format(time.RFC3339Nano)
	anchors := make([]Anchor, 0, len(tenants))
	for _, t := range tenants {
		rs := byTenant[t]
		sort.SliceStable(rs, func(i, j int) bool { return rs[i].Sequence < rs[j].Sequence })
		hashes := make([]string, len(rs))
		for i, r := range rs {
			hashes[i] = r.Hash
		}
		root, err := merkleRoot(hashes)
		if err != nil {
			return nil, err
		}
		anchors = append(anchors, Anchor{
			Tenant:     t,
			Sequence:   rs[len(rs)-1].Sequence,
			Count:      len(rs),
			Head:       rs[len(rs)-1].Hash,
			MerkleRoot: root,
			AnchoredAt: ts,
		})
	}
	return anchors, nil
}

// Anchorer publishes anchors to an external sink.
//
// Production implementations write to WORM storage or a third party; the
// interface exists so that swapping the sink never changes how anchors are
// computed or verified.
type Anchorer interface {
	Publish(ctx context.Context, anchors []Anchor) error
}

// FileAnchorer appends anchors to a local file, one JSON object per line.
//
// It is the reference sink and the right one for a self-hosted single node whose
// anchor file is shipped off-host (to S3 Object Lock, say) out of band. On its
// own, on a host the attacker controls, it is only a starting point — see the
// package comment.
type FileAnchorer struct{ path string }

// NewFileAnchorer builds a FileAnchorer writing to path.
func NewFileAnchorer(path string) *FileAnchorer { return &FileAnchorer{path: path} }

// Publish appends the anchors to the file, flushed before returning.
func (f *FileAnchorer) Publish(_ context.Context, anchors []Anchor) error {
	fh, err := os.OpenFile(filepath.Clean(f.path), os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
	if err != nil {
		return fmt.Errorf("evidence: cannot open anchor file: %w", err)
	}
	defer fh.Close()
	for _, a := range anchors {
		line, err := json.Marshal(a)
		if err != nil {
			return fmt.Errorf("evidence: cannot encode anchor: %w", err)
		}
		if _, err := fh.Write(append(line, '\n')); err != nil {
			return fmt.Errorf("evidence: cannot write anchor: %w", err)
		}
	}
	return fh.Sync()
}

// ReadAnchorFile loads anchors from a FileAnchorer file.
func ReadAnchorFile(path string) ([]Anchor, error) {
	fh, err := os.Open(filepath.Clean(path))
	if err != nil {
		return nil, err
	}
	defer fh.Close()

	var out []Anchor
	sc := bufio.NewScanner(fh)
	sc.Buffer(make([]byte, 0, 64*1024), 1024*1024)
	line := 0
	for sc.Scan() {
		line++
		b := bytes.TrimSpace(sc.Bytes())
		if len(b) == 0 {
			continue
		}
		var a Anchor
		if err := json.Unmarshal(b, &a); err != nil {
			return nil, fmt.Errorf("evidence: anchor line %d is invalid: %w", line, err)
		}
		out = append(out, a)
	}
	if err := sc.Err(); err != nil {
		return nil, err
	}
	return out, nil
}

// VerifyAgainstAnchors checks a set of records against previously published
// anchors.
//
// This is the check that catches a full-log rewrite. Verify alone confirms the
// log is internally consistent; this confirms it still matches what was
// externally committed. For every anchor, the records up to that sequence must
// reproduce the anchored head and Merkle root — and the records must actually
// reach that sequence, so a truncation below an anchored point is caught too.
func VerifyAgainstAnchors(records []Record, anchors []Anchor) error {
	if err := Verify(records); err != nil {
		return err
	}

	byTenant := map[string][]Record{}
	for _, r := range records {
		byTenant[r.Tenant] = append(byTenant[r.Tenant], r)
	}

	for _, a := range anchors {
		rs := byTenant[a.Tenant]
		sort.SliceStable(rs, func(i, j int) bool { return rs[i].Sequence < rs[j].Sequence })

		if uint64(len(rs)) < a.Sequence {
			return &AnchorMismatch{Tenant: a.Tenant, Sequence: a.Sequence,
				Problem: fmt.Sprintf("chain has only %d records but an anchor commits to sequence %d (records were removed)", len(rs), a.Sequence)}
		}

		covered := rs[:a.Sequence]
		hashes := make([]string, len(covered))
		for i, r := range covered {
			hashes[i] = r.Hash
		}
		root, err := merkleRoot(hashes)
		if err != nil {
			return err
		}
		head := covered[len(covered)-1].Hash

		if head != a.Head {
			return &AnchorMismatch{Tenant: a.Tenant, Sequence: a.Sequence,
				Problem: fmt.Sprintf("head diverges from anchor: chain %s, anchored %s", shortHash(head), shortHash(a.Head))}
		}
		if root != a.MerkleRoot {
			return &AnchorMismatch{Tenant: a.Tenant, Sequence: a.Sequence,
				Problem: fmt.Sprintf("Merkle root diverges from anchor: chain %s, anchored %s", shortHash(root), shortHash(a.MerkleRoot))}
		}
	}
	return nil
}

// VerifyAnchorSignatures checks that every anchor is signed and valid under the
// given public key. It is separate from VerifyAgainstAnchors because the two
// answer different questions: VerifyAgainstAnchors asks "does the chain still
// match what was committed?", this asks "was that commitment made by the key we
// trust?". A full-log-plus-anchor rewrite passes the first and fails this.
func VerifyAnchorSignatures(anchors []Anchor, pub ed25519.PublicKey) error {
	if len(pub) != ed25519.PublicKeySize {
		return fmt.Errorf("evidence: invalid verification key size %d", len(pub))
	}
	for _, a := range anchors {
		if err := a.VerifySignature(pub); err != nil {
			return err
		}
	}
	return nil
}

// AnchorMismatch reports that a chain no longer matches an external anchor.
type AnchorMismatch struct {
	Tenant   string
	Sequence uint64
	Problem  string
}

func (e *AnchorMismatch) Error() string {
	return fmt.Sprintf("evidence: tenant %s sequence %d: %s", e.Tenant, e.Sequence, e.Problem)
}
