package main

import (
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"

	"github.com/runtimex/runtimex/internal/adapters/whatsapp"
	"github.com/runtimex/runtimex/internal/core/principal"
	"github.com/runtimex/runtimex/internal/enforcement/approvals"
	"github.com/runtimex/runtimex/internal/enforcement/gateway"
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
//	RUNTIMEX_WHATSAPP_NUMBERS       "tenant:approver=+E164,..." dev number map
func buildWhatsAppApprovals(recorder approvals.Recorder, pending approvals.PendingStore, out io.Writer) (*approvals.Manager, map[string]gateway.InboundChannel, func(*http.Request) bool) {
	sid := os.Getenv("RUNTIMEX_WHATSAPP_ACCOUNT_SID")
	token := os.Getenv("RUNTIMEX_WHATSAPP_AUTH_TOKEN")
	from := os.Getenv("RUNTIMEX_WHATSAPP_FROM")
	if sid == "" || token == "" || from == "" {
		return nil, nil, nil
	}

	transport := whatsapp.NewTwilioTransport(sid, token, from)
	numbers := parseNumberMap(os.Getenv("RUNTIMEX_WHATSAPP_NUMBERS"))
	channel := whatsapp.New(transport, numbers)

	// A durable pending store (present with -db) survives a restart, so an
	// approver's reply after one still resolves the request it belongs to.
	// Without it the Manager falls back to in-memory, which safely denies an
	// in-flight approval across a restart but loses it.
	opts := approvals.Options{Recorder: recorder}
	if pending != nil {
		opts.Pending = pending
		fmt.Fprintln(out, "durable pending-approval store")
	}
	mgr, err := approvals.New(opts)
	if err != nil {
		fmt.Fprintf(out, "whatsapp approvals disabled: %v\n", err)
		return nil, nil, nil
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
	return mgr, inbound, validator
}

// mapNumbers is a static NumberResolver built from an env string.
//
// It is a development convenience. A production deployment resolves a subject to
// their number from the same directory that anchors identity, so the number is
// authoritative and cannot be supplied by the caller.
type mapNumbers map[string]string

func (m mapNumbers) Number(tenant principal.TenantID, approver string) (string, bool) {
	n, ok := m[string(tenant)+":"+approver]
	return n, ok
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
