package pdp

import (
	"crypto/rand"
	"encoding/base32"
	"strings"
)

var idEncoding = base32.NewEncoding("0123456789abcdefghjkmnpqrstvwxyz").WithPadding(base32.NoPadding)

// defaultID produces a decision identifier from the cryptographic RNG.
//
// Identifiers are random rather than sequential: a guessable decision id would
// let a caller probe for other tenants' decisions by enumeration, and it would
// leak decision volume.
func defaultID() string {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		// crypto/rand failing means the process cannot generate unpredictable
		// identifiers. Continuing with a predictable one would silently weaken
		// the property this function exists to provide.
		panic("pdp: cannot read from the system CSPRNG: " + err.Error())
	}
	return "dec_" + strings.ToLower(idEncoding.EncodeToString(b[:]))
}

// NewNonce produces a contract nonce meeting the domain minimum length.
func NewNonce() string {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		panic("pdp: cannot read from the system CSPRNG: " + err.Error())
	}
	return idEncoding.EncodeToString(b[:])
}
