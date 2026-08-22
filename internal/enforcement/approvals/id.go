package approvals

import (
	"crypto/rand"
	"encoding/base32"
	"strings"
)

var idEncoding = base32.NewEncoding("0123456789abcdefghjkmnpqrstvwxyz").WithPadding(base32.NoPadding)

// defaultID produces an unguessable request id from the CSPRNG.
//
// Request ids appear in callback URLs and OTP prompts, so a guessable id would
// let an attacker try to resolve a request they were never sent. Randomness is
// the cheap defence; the Manager's authorization check is the real one.
func defaultID() string {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		panic("approvals: cannot read from the system CSPRNG: " + err.Error())
	}
	return "apr_" + strings.ToLower(idEncoding.EncodeToString(b[:]))
}
