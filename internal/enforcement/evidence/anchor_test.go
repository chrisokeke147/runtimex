package evidence

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"path/filepath"
	"testing"
	"time"

	"github.com/chrisokeke147/runtimex/internal/core/actioncontract"
	"github.com/chrisokeke147/runtimex/internal/core/decision"
	"github.com/chrisokeke147/runtimex/internal/core/principal"
)

func anchorDecision(seq int, verdict decision.Verdict) decision.Decision {
	p := principal.Principal{
		Tenant:          "ten_a",
		Agent:           principal.Agent{ID: "agt", Name: "agent", Version: "1.0.0"},
		AssertionSource: principal.AssertionSourceRuntimeXVerified,
	}
	d := decision.Decision{
		ID:             "dec_" + itoa(seq),
		Tenant:         p.Tenant,
		Principal:      p,
		Tool:           "tl_wallet",
		ToolName:       "wallet",
		Operation:      "withdraw",
		Resource:       actioncontract.Resource{Type: "wallet", ID: "w1"},
		ParametersHash: "hash" + itoa(seq),
		Verdict:        verdict,
		Risk:           decision.NewRisk(10),
		DecidedAt:      time.Date(2026, 8, 18, 12, 0, seq, 0, time.UTC),
		Nonce:          "nonce-0123456789abcdef",
		Proof:          decision.Proof{PolicyBundleDigest: "b", EngineVersion: "0.1.0"},
	}
	if verdict != decision.VerdictAllow {
		d.Reasons = []decision.Reason{{Code: decision.ReasonPolicyMatch, Policy: "p@1"}}
	}
	return d
}

func itoa(i int) string {
	if i == 0 {
		return "0"
	}
	var b []byte
	for i > 0 {
		b = append([]byte{byte('0' + i%10)}, b...)
		i /= 10
	}
	return string(b)
}

func buildChain(t *testing.T, n int) ([]Record, string) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "evidence.log")
	w, err := Open(path)
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	for i := 1; i <= n; i++ {
		if _, err := w.Append(anchorDecision(i, decision.VerdictAllow)); err != nil {
			t.Fatalf("append: %v", err)
		}
	}
	_ = w.Close()
	recs, err := ReadFile(path)
	if err != nil {
		t.Fatalf("read: %v", err)
	}
	return recs, path
}

func TestAnchorRoundTrip(t *testing.T) {
	recs, _ := buildChain(t, 5)
	now := time.Date(2026, 8, 18, 13, 0, 0, 0, time.UTC)

	anchors, err := ComputeAnchors(recs, now)
	if err != nil {
		t.Fatalf("ComputeAnchors: %v", err)
	}
	if len(anchors) != 1 {
		t.Fatalf("expected 1 tenant anchor, got %d", len(anchors))
	}
	a := anchors[0]
	if a.Sequence != 5 || a.Count != 5 {
		t.Errorf("anchor covers %d/%d, want 5/5", a.Sequence, a.Count)
	}
	if a.Head != recs[4].Hash {
		t.Errorf("anchor head %s does not match chain head %s", a.Head, recs[4].Hash)
	}
	if a.MerkleRoot == "" {
		t.Error("anchor has no Merkle root")
	}

	// An intact chain verifies against its own anchor.
	if err := VerifyAgainstAnchors(recs, anchors); err != nil {
		t.Errorf("intact chain failed anchor verification: %v", err)
	}
}

// The Merkle root is deterministic: the same records always produce the same
// root, so an anchor is reproducible by anyone holding the records.
func TestMerkleRootIsDeterministic(t *testing.T) {
	recs, _ := buildChain(t, 7)
	now := time.Now()
	a1, err := ComputeAnchors(recs, now)
	if err != nil {
		t.Fatal(err)
	}
	a2, err := ComputeAnchors(recs, now)
	if err != nil {
		t.Fatal(err)
	}
	if a1[0].MerkleRoot != a2[0].MerkleRoot {
		t.Error("Merkle root is not deterministic")
	}
}

// This is the whole point of anchoring: a full, internally-consistent rewrite
// of the evidence log — one that passes Verify — is still caught, because the
// externally held anchor commits to the original root.
func TestAnchorCatchesConsistentRewrite(t *testing.T) {
	recs, _ := buildChain(t, 4)
	anchors, err := ComputeAnchors(recs, time.Now())
	if err != nil {
		t.Fatal(err)
	}

	// Rewrite the log from scratch with different content, rebuilding the chain
	// so it is internally valid — exactly what an attacker who controls the file
	// would do.
	path := filepath.Join(t.TempDir(), "rewritten.log")
	w, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	for i := 1; i <= 4; i++ {
		d := anchorDecision(i, decision.VerdictAllow)
		d.ParametersHash = "TAMPERED" + itoa(i) // different content
		if _, err := w.Append(d); err != nil {
			t.Fatal(err)
		}
	}
	_ = w.Close()
	rewritten, err := ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}

	// The rewritten chain is internally consistent...
	if err := Verify(rewritten); err != nil {
		t.Fatalf("rewritten chain should be internally valid: %v", err)
	}
	// ...but it no longer matches the anchor.
	err = VerifyAgainstAnchors(rewritten, anchors)
	if err == nil {
		t.Fatal("a consistent rewrite passed anchor verification")
	}
	var mm *AnchorMismatch
	if !asAnchorMismatch(err, &mm) {
		t.Fatalf("expected AnchorMismatch, got %T: %v", err, err)
	}
}

// Truncating the log below an anchored sequence is caught: the anchor commits
// to records that are no longer present.
func TestAnchorCatchesTruncation(t *testing.T) {
	recs, _ := buildChain(t, 6)
	anchors, err := ComputeAnchors(recs, time.Now()) // commits to sequence 6
	if err != nil {
		t.Fatal(err)
	}

	truncated := recs[:3] // drop the last three records
	if err := Verify(truncated); err != nil {
		t.Fatalf("truncated chain should be internally valid: %v", err)
	}
	if err := VerifyAgainstAnchors(truncated, anchors); err == nil {
		t.Error("truncation below an anchored sequence was not caught")
	}
}

// Anchoring a broken chain is refused: it would publish a commitment to
// already-corrupt data.
func TestComputeAnchorsRefusesBrokenChain(t *testing.T) {
	recs, _ := buildChain(t, 3)
	recs[1].Hash = "tampered"
	if _, err := ComputeAnchors(recs, time.Now()); err == nil {
		t.Error("ComputeAnchors accepted a broken chain")
	}
}

func TestFileAnchorerRoundTrip(t *testing.T) {
	recs, _ := buildChain(t, 3)
	anchors, err := ComputeAnchors(recs, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "anchors.log")
	fa := NewFileAnchorer(path)

	// Publishing twice appends, mirroring periodic anchoring.
	if err := fa.Publish(context.Background(), anchors); err != nil {
		t.Fatal(err)
	}
	if err := fa.Publish(context.Background(), anchors); err != nil {
		t.Fatal(err)
	}
	read, err := ReadAnchorFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if len(read) != 2 {
		t.Fatalf("expected 2 appended anchors, got %d", len(read))
	}
	if read[0].Head != anchors[0].Head {
		t.Error("round-tripped anchor head does not match")
	}
	// The records still verify against the anchors read back from the file.
	if err := VerifyAgainstAnchors(recs, read); err != nil {
		t.Errorf("records failed verification against file anchors: %v", err)
	}
}

func asAnchorMismatch(err error, target **AnchorMismatch) bool {
	m, ok := err.(*AnchorMismatch)
	if ok {
		*target = m
	}
	return ok
}

func TestSignedAnchorRoundTrip(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("keygen: %v", err)
	}
	recs, _ := buildChain(t, 3)
	anchors, err := ComputeAnchors(recs, time.Now())
	if err != nil {
		t.Fatalf("compute: %v", err)
	}
	if err := SignAnchors(anchors, priv, "k1"); err != nil {
		t.Fatalf("sign: %v", err)
	}
	for _, a := range anchors {
		if a.KeyID != "k1" || a.Signature == "" {
			t.Fatal("anchor was not signed")
		}
	}
	if err := VerifyAnchorSignatures(anchors, pub); err != nil {
		t.Errorf("valid signatures rejected: %v", err)
	}
}

func TestSignedAnchorRejectsTamperedField(t *testing.T) {
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	recs, _ := buildChain(t, 2)
	anchors, _ := ComputeAnchors(recs, time.Now())
	_ = SignAnchors(anchors, priv, "k1")

	// Flip the committed head after signing: the signature must no longer verify.
	anchors[0].Head = "deadbeef" + anchors[0].Head[8:]
	if err := VerifyAnchorSignatures(anchors, pub); err == nil {
		t.Fatal("tampered anchor passed signature verification")
	}
}

func TestSignedAnchorRejectsWrongKey(t *testing.T) {
	_, priv, _ := ed25519.GenerateKey(rand.Reader)
	otherPub, _, _ := ed25519.GenerateKey(rand.Reader)
	recs, _ := buildChain(t, 2)
	anchors, _ := ComputeAnchors(recs, time.Now())
	_ = SignAnchors(anchors, priv, "k1")

	if err := VerifyAnchorSignatures(anchors, otherPub); err == nil {
		t.Fatal("anchor verified under a key that did not sign it")
	}
}

func TestUnsignedAnchorFailsWhenKeyRequired(t *testing.T) {
	pub, _, _ := ed25519.GenerateKey(rand.Reader)
	recs, _ := buildChain(t, 1)
	anchors, _ := ComputeAnchors(recs, time.Now())
	if err := VerifyAnchorSignatures(anchors, pub); err == nil {
		t.Fatal("unsigned anchor accepted when a verification key was supplied")
	}
}
