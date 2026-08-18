package policy

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"sort"
	"strings"
)

// Bundle is a compiled, digested, optionally signed set of policy packs.
//
// The digest is what a Decision records, so "which rules were actually in
// force" is answerable after the fact. The signature is what lets a data plane
// serve from a cached bundle during a control-plane outage without trusting the
// cache: an attacker who can write the cache still cannot forge a bundle.
type Bundle struct {
	packs  []Pack
	cedar  string
	digest string

	// signature over the canonical form, empty when unsigned.
	signature []byte
}

// CanonicalForm is the exact byte sequence the digest and signature cover.
//
// Packs are sorted by name and rules by their evaluation order, so two bundles
// built from the same inputs in a different order produce the same digest.
// Without that, a redeploy would look like a policy change.
func (b Bundle) CanonicalForm() []byte {
	var sb strings.Builder
	sb.WriteString("runtimex-policy-bundle/v1\n")
	packs := append([]Pack(nil), b.packs...)
	sort.Slice(packs, func(i, j int) bool { return packs[i].Metadata.Name < packs[j].Metadata.Name })
	for _, p := range packs {
		fmt.Fprintf(&sb, "pack %s@%d\n", p.Metadata.Name, p.Metadata.Version)
		for _, r := range sortedRules(p.Rules) {
			src, err := CompileRule(r)
			if err != nil {
				// Unreachable: a Bundle only exists after successful
				// compilation. Encoding the error keeps the digest from
				// silently matching a different rule set if that changes.
				fmt.Fprintf(&sb, "rule %s ERROR %v\n", r.Name, err)
				continue
			}
			fmt.Fprintf(&sb, "rule %s\n%s", r.Name, src)
		}
	}
	return []byte(sb.String())
}

// Digest is the hex SHA-256 over the canonical form.
func (b Bundle) Digest() string { return b.digest }

// CedarSource returns the generated Cedar for inspection.
func (b Bundle) CedarSource() string { return b.cedar }

// Packs returns the bundle's packs.
func (b Bundle) Packs() []Pack { return append([]Pack(nil), b.packs...) }

// RuleCount reports how many rules the bundle carries.
func (b Bundle) RuleCount() int {
	n := 0
	for _, p := range b.packs {
		n += len(p.Rules)
	}
	return n
}

// Sign attaches an Ed25519 signature over the canonical form.
func (b *Bundle) Sign(priv ed25519.PrivateKey) error {
	if len(priv) != ed25519.PrivateKeySize {
		return fmt.Errorf("policy: invalid signing key size %d", len(priv))
	}
	b.signature = ed25519.Sign(priv, b.CanonicalForm())
	return nil
}

// Signature returns the detached signature, or nil when unsigned.
func (b Bundle) Signature() []byte { return append([]byte(nil), b.signature...) }

// Verify checks the bundle's digest and, when a key is supplied, its signature.
//
// The digest is always recomputed rather than trusted, so a tampered in-memory
// bundle is caught even in an unsigned deployment.
func (b Bundle) Verify(pub ed25519.PublicKey) error {
	canonical := b.CanonicalForm()
	sum := sha256.Sum256(canonical)
	if got := hex.EncodeToString(sum[:]); got != b.digest {
		return fmt.Errorf("policy: bundle digest mismatch: recorded %s, computed %s", b.digest, got)
	}
	if pub == nil {
		return nil
	}
	if len(b.signature) == 0 {
		return fmt.Errorf("policy: bundle is unsigned but a verification key was supplied")
	}
	if !ed25519.Verify(pub, canonical, b.signature) {
		return fmt.Errorf("policy: bundle signature verification failed")
	}
	return nil
}
