package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"os"
	"path/filepath"
	"testing"

	"github.com/chrisokeke147/runtimex/internal/enforcement/evidence"
)

// The signature is only trustworthy if the verifier recomputes the signed bytes
// from its own code. This asserts the verifier's independent signingBytes
// agrees with the producer library byte for byte — if they ever diverge, a
// valid signature would appear invalid (or worse), which is exactly what this
// guards against.
func TestVerifierSigningBytesMatchLibrary(t *testing.T) {
	lib := evidence.Anchor{
		Tenant:     "ten_try",
		Sequence:   7,
		Count:      7,
		Head:       "abc123",
		MerkleRoot: "def456",
		AnchoredAt: "2026-08-26T00:00:00Z",
	}
	ver := anchorRecord{
		Tenant:     lib.Tenant,
		Sequence:   lib.Sequence,
		Count:      lib.Count,
		Head:       lib.Head,
		MerkleRoot: lib.MerkleRoot,
		AnchoredAt: lib.AnchoredAt,
	}
	if !bytes.Equal(lib.SigningBytes(), ver.signingBytes()) {
		t.Fatal("verifier and library disagree on an anchor's signing bytes")
	}
}

// End-to-end: keygen -> sign anchors -> verify with the public key. The whole
// path a deployment uses, exercised through the CLI commands.
func TestSignedAnchorCLIRoundTrip(t *testing.T) {
	dir := t.TempDir()
	evPath := writeChain(t)
	anchorsPath := filepath.Join(dir, "anchors.log")
	privPath := filepath.Join(dir, "k.priv")
	pubPath := filepath.Join(dir, "k.pub")

	var out bytes.Buffer
	if err := cmdKeygen([]string{"-priv", privPath, "-pub", pubPath}, &out); err != nil {
		t.Fatalf("keygen: %v", err)
	}
	if err := cmdAnchor([]string{"-evidence", evPath, "-anchors", anchorsPath, "-anchor-key", privPath, "-key-id", "k1"}, &out); err != nil {
		t.Fatalf("anchor: %v\n%s", err, out.String())
	}

	out.Reset()
	if err := cmdVerify([]string{"-evidence", evPath, "-anchors", anchorsPath, "-anchor-key", pubPath}, &out); err != nil {
		t.Fatalf("verify with signatures failed: %v\n%s", err, out.String())
	}
	if !bytes.Contains(out.Bytes(), []byte("verified signatures on")) {
		t.Errorf("expected signature verification note, got:\n%s", out.String())
	}
}

// A verifier that asks for signatures must reject an unsigned anchor file rather
// than silently accepting it.
func TestVerifyRejectsUnsignedAnchorsWhenKeyGiven(t *testing.T) {
	dir := t.TempDir()
	evPath := writeChain(t)
	anchorsPath := filepath.Join(dir, "anchors.log")
	pubPath := filepath.Join(dir, "k.pub")

	pub, _, _ := ed25519.GenerateKey(rand.Reader)
	if err := os.WriteFile(pubPath, []byte(hexOf(pub)), 0o600); err != nil {
		t.Fatal(err)
	}

	// Anchor WITHOUT a key -> unsigned file.
	var out bytes.Buffer
	if err := cmdAnchor([]string{"-evidence", evPath, "-anchors", anchorsPath}, &out); err != nil {
		t.Fatalf("anchor: %v", err)
	}

	out.Reset()
	if err := cmdVerify([]string{"-evidence", evPath, "-anchors", anchorsPath, "-anchor-key", pubPath}, &out); err == nil {
		t.Fatalf("verify accepted unsigned anchors under a key:\n%s", out.String())
	}
}

// The attack the signature is for: an adversary who owns both files rewrites the
// evidence log AND recomputes a matching anchor. Structural verification passes;
// signature verification, lacking the private key, does not.
func TestSignedAnchorCatchesFullRewrite(t *testing.T) {
	dir := t.TempDir()
	evPath := writeChain(t)
	anchorsPath := filepath.Join(dir, "anchors.log")
	privPath := filepath.Join(dir, "k.priv")
	pubPath := filepath.Join(dir, "k.pub")

	var out bytes.Buffer
	if err := cmdKeygen([]string{"-priv", privPath, "-pub", pubPath}, &out); err != nil {
		t.Fatalf("keygen: %v", err)
	}
	if err := cmdAnchor([]string{"-evidence", evPath, "-anchors", anchorsPath, "-anchor-key", privPath, "-key-id", "k1"}, &out); err != nil {
		t.Fatalf("anchor: %v", err)
	}

	// The attacker forges their own key and re-anchors the (hypothetically
	// rewritten) chain with it -- the best they can do without the real key.
	forgedPriv := filepath.Join(dir, "forged.priv")
	forgedPub := filepath.Join(dir, "forged.pub")
	forgedAnchors := filepath.Join(dir, "forged-anchors.log")
	if err := cmdKeygen([]string{"-priv", forgedPriv, "-pub", forgedPub}, &out); err != nil {
		t.Fatalf("forged keygen: %v", err)
	}
	if err := cmdAnchor([]string{"-evidence", evPath, "-anchors", forgedAnchors, "-anchor-key", forgedPriv, "-key-id", "k1"}, &out); err != nil {
		t.Fatalf("forged anchor: %v", err)
	}

	// Verified against the REAL public key, the forged anchors do not check out.
	out.Reset()
	if err := cmdVerify([]string{"-evidence", evPath, "-anchors", forgedAnchors, "-anchor-key", pubPath}, &out); err == nil {
		t.Fatalf("forged anchors verified under the real key:\n%s", out.String())
	}
}

func TestKeygenRefusesToClobber(t *testing.T) {
	dir := t.TempDir()
	privPath := filepath.Join(dir, "k.priv")
	pubPath := filepath.Join(dir, "k.pub")

	var out bytes.Buffer
	if err := cmdKeygen([]string{"-priv", privPath, "-pub", pubPath}, &out); err != nil {
		t.Fatalf("first keygen: %v", err)
	}
	if err := cmdKeygen([]string{"-priv", privPath, "-pub", pubPath}, &out); err == nil {
		t.Fatal("second keygen overwrote an existing key without -force")
	}
}

func hexOf(b []byte) string {
	const h = "0123456789abcdef"
	out := make([]byte, len(b)*2)
	for i, c := range b {
		out[i*2] = h[c>>4]
		out[i*2+1] = h[c&0x0f]
	}
	return string(out)
}
