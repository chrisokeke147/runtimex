package main

import (
	"encoding/hex"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"

	"github.com/chrisokeke147/runtimex/internal/adapters/whatsapp"
	"github.com/chrisokeke147/runtimex/internal/core/principal"
	"github.com/chrisokeke147/runtimex/internal/enforcement/approvals"
	"github.com/chrisokeke147/runtimex/internal/enforcement/gateway"
	"github.com/chrisokeke147/runtimex/internal/persistence"
)

// buildWhatsAppApprovals wires the approval loop when Twilio is configured, and
// returns (nil, nil, nil) otherwise so RuntimeX stays decision-only.
//
// Configuration is read from the environment, never from flags or files
// committed to the repo, so a credential never lands in shell history or source:
//
//	RUNTIMEX_WHATSAPP_ACCOUNT_SID
//	RUNTIMEX_WHATSAPP_AUTH_TOKEN
//	RUNTIMEX_WHATSAPP_FROM          e.g. "whatsapp:+14155238886"
//	RUNTIMEX_WHATSAPP_PUBLIC_URL    the exact inbound URL Twilio calls (for
//	                                signature validation); optional
//	RUNTIMEX_WHATSAPP_NUMBERS       optional dev fallback map, see mapNumbers
//	RUNTIMEX_APPROVAL_CODE_KEY      hex secret (>= 32 bytes) keying approval-code
//	                                MACs; with -db it lets an in-flight approval
//	                                survive a restart
//
// Approver numbers are resolved from the identity directory first: for
// "subject:self" the code goes to the contact registered for that subject. The
// env map is consulted only when the directory has no answer, and only exists
// so a developer can try the loop without populating contacts.
func buildWhatsAppApprovals(recorder approvals.Recorder, durable *persistence.DB, dir whatsapp.ContactDirectory, out io.Writer) (*approvals.Manager, map[string]gateway.InboundChannel, func(*http.Request) bool, error) {
	sid := os.Getenv("RUNTIMEX_WHATSAPP_ACCOUNT_SID")
	token := os.Getenv("RUNTIMEX_WHATSAPP_AUTH_TOKEN")
	from := os.Getenv("RUNTIMEX_WHATSAPP_FROM")
	if sid == "" || token == "" || from == "" {
		return nil, nil, nil, nil
	}

	// A malformed key is a configuration error, not something to paper over:
	// silently falling back would leave the operator believing approvals
	// survive restarts when they do not.
	key, err := parseCodeKey(os.Getenv("RUNTIMEX_APPROVAL_CODE_KEY"))
	if err != nil {
		return nil, nil, nil, err
	}
	var chOpts []whatsapp.Option
	if key != nil {
		chOpts = append(chOpts, whatsapp.WithCodeKey(key))
	}
	switch {
	case durable != nil && key != nil:
		chOpts = append(chOpts, whatsapp.WithCodeStore(durable.ApprovalCodeStore()))
		fmt.Fprintln(out, "whatsapp: durable approval codes (in-flight approvals survive a restart)")
	case durable != nil:
		fmt.Fprintln(out, "whatsapp: approval codes are in-memory; set RUNTIMEX_APPROVAL_CODE_KEY so in-flight approvals survive a restart")
	}

	transport := whatsapp.NewTwilioTransport(sid, token, from)
	resolvers := whatsapp.Chain{whatsapp.DirectoryNumbers{Dir: dir}}
	if devMap := parseNumberMap(os.Getenv("RUNTIMEX_WHATSAPP_NUMBERS")); len(devMap) > 0 {
		resolvers = append(resolvers, devMap)
		fmt.Fprintln(out, "whatsapp: RUNTIMEX_WHATSAPP_NUMBERS is a development fallback; register subject contacts in the directory for production")
	}
	channel := whatsapp.New(transport, resolvers, chOpts...)

	// With -db, pending requests are durable too. They only help across a
	// restart when the channel's codes are durable as well (see above);
	// otherwise the reply finds no code and the approval is denied by omission.
	opts := approvals.Options{Recorder: recorder}
	if durable != nil {
		opts.Pending = durable.PendingApprovalStore()
	}
	mgr, err := approvals.New(opts)
	if err != nil {
		fmt.Fprintf(out, "whatsapp approvals disabled: %v\n", err)
		return nil, nil, nil, nil
	}
	mgr.Register(channel)

	inbound := map[string]gateway.InboundChannel{whatsapp.ChannelName: channel}

	var validator func(*http.Request) bool
	if publicURL := os.Getenv("RUNTIMEX_WHATSAPP_PUBLIC_URL"); publicURL != "" {
		validator = func(r *http.Request) bool {
			if err := r.ParseForm(); err != nil {
				return false
			}
			return transport.ValidateSignature(publicURL, r.PostForm, r.Header.Get("X-Twilio-Signature"))
		}
		fmt.Fprintln(out, "whatsapp approvals enabled (Twilio, signature-validated)")
	} else {
		fmt.Fprintln(out, "whatsapp approvals enabled (Twilio); set RUNTIMEX_WHATSAPP_PUBLIC_URL to validate webhook signatures")
	}
	return mgr, inbound, validator, nil
}

// mapNumbers is a static NumberResolver built from an env string of
// "key=+E164" pairs, where key is "tenant:approver" (e.g. "ten_x:role:finance")
// or, for self-confirmation, "tenant:subject_id".
//
// It is a development convenience only. Production resolves the number from the
// identity directory, where it is authoritative; this map is consulted after
// the directory and never overrides it.
type mapNumbers map[string]string

func (m mapNumbers) Number(tenant principal.TenantID, subject principal.SubjectID, approver string) (string, bool) {
	if n, ok := m[string(tenant)+":"+approver]; ok {
		return n, true
	}
	if approver == whatsapp.ApproverSelf && subject != "" {
		n, ok := m[string(tenant)+":"+string(subject)]
		return n, ok
	}
	return "", false
}

func parseNumberMap(s string) mapNumbers {
	out := mapNumbers{}
	for _, pair := range strings.Split(s, ",") {
		pair = strings.TrimSpace(pair)
		if pair == "" {
			continue
		}
		if k, v, ok := strings.Cut(pair, "="); ok {
			out[strings.TrimSpace(k)] = strings.TrimSpace(v)
		}
	}
	return out
}

// parseCodeKey decodes RUNTIMEX_APPROVAL_CODE_KEY. Empty means "not configured"
// (nil, nil). Anything set must be hex and at least whatsapp.MinCodeKeyBytes
// long: a present-but-bad key is an error, never a silent downgrade.
//
// Generate one with, for example:  openssl rand -hex 32
func parseCodeKey(v string) ([]byte, error) {
	v = strings.TrimSpace(v)
	if v == "" {
		return nil, nil
	}
	key, err := hex.DecodeString(v)
	if err != nil {
		return nil, fmt.Errorf("RUNTIMEX_APPROVAL_CODE_KEY is not valid hex")
	}
	if len(key) < whatsapp.MinCodeKeyBytes {
		return nil, fmt.Errorf("RUNTIMEX_APPROVAL_CODE_KEY must be at least %d bytes (%d hex characters); got %d bytes",
			whatsapp.MinCodeKeyBytes, 2*whatsapp.MinCodeKeyBytes, len(key))
	}
	return key, nil
}
