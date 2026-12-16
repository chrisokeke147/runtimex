package gateway

import (
	"errors"
	"net/http"

	"github.com/chrisokeke147/runtimex/internal/enforcement/approvals"
)

// handleInbound receives a human's reply on a delivery channel and resolves the
// approval it belongs to.
//
// The flow is deliberately narrow. The channel maps the sender and the message
// text to a pending request and verifies it — an unauthorized reply (wrong code,
// expired, no such request) resolves nothing. Only an authorized reply reaches
// the resolver, which records the approval that a re-evaluation will read.
//
// The endpoint always answers 200 to a well-formed request, whether or not the
// reply approved anything. A provider webhook retries on non-2xx, and a wrong
// code is a normal outcome, not a transport failure — surfacing it as an error
// would cause pointless retries and could leak whether a request exists.
func (s *Server) handleInbound(w http.ResponseWriter, r *http.Request) {
	if s.approvals == nil || len(s.inbound) == 0 {
		writeError(w, http.StatusNotImplemented, "inbound_not_configured",
			"this RuntimeX instance has no approval channels configured")
		return
	}

	// Optional webhook authentication (a provider signature). When configured,
	// an unauthenticated request is refused before any lookup.
	if s.validate != nil && !s.validate(r) {
		writeError(w, http.StatusForbidden, "invalid_signature",
			"the inbound webhook could not be authenticated")
		return
	}

	channelName := r.PathValue("channel")
	channel, ok := s.inbound[channelName]
	if !ok {
		writeError(w, http.StatusNotFound, "unknown_channel",
			"no inbound handler is registered for this channel")
		return
	}

	if err := r.ParseForm(); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_request", "the webhook body could not be parsed")
		return
	}
	// Provider-neutral field names, with Twilio's capitalised form as the
	// common case. "From" is the sender's number; "Body" is the message text.
	from := firstNonEmpty(r.PostForm.Get("From"), r.PostForm.Get("from"))
	body := firstNonEmpty(r.PostForm.Get("Body"), r.PostForm.Get("body"))
	if from == "" {
		writeError(w, http.StatusBadRequest, "invalid_request", "the webhook carried no sender")
		return
	}

	requestID, decision, matched := channel.VerifyInbound(from, body)
	if !matched {
		// No pending request for this sender: a stray or duplicate message.
		writeJSON(w, http.StatusOK, map[string]any{"status": "no_pending_request"})
		return
	}

	err := s.approvals.Respond(requestID, decision)
	switch {
	case err == nil:
		s.log.Info("approval resolved via inbound",
			"channel", channelName, "request", requestID, "approved", decision.Authorized)
		writeJSON(w, http.StatusOK, map[string]any{"status": "approved"})
	case errors.Is(err, approvals.ErrNotAuthorized):
		// A wrong or unverifiable code. The request stays open for a correct
		// reply; this is a normal outcome, answered 200 so the provider does
		// not retry.
		writeJSON(w, http.StatusOK, map[string]any{"status": "not_authorized"})
	case errors.Is(err, approvals.ErrRequestExpired):
		writeJSON(w, http.StatusOK, map[string]any{"status": "expired"})
	case errors.Is(err, approvals.ErrUnknownRequest):
		writeJSON(w, http.StatusOK, map[string]any{"status": "no_pending_request"})
	default:
		s.log.Error("approval resolution failed", "channel", channelName, "request", requestID, "error", err)
		writeError(w, http.StatusInternalServerError, "resolution_failed", "the approval could not be recorded")
	}
}

func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if v != "" {
			return v
		}
	}
	return ""
}
