package gateway

import (
	"errors"
	"net/http"
	"strings"

	"github.com/runtimex/runtimex/internal/core/actioncontract"
	"github.com/runtimex/runtimex/internal/core/decision"
	"github.com/runtimex/runtimex/internal/enforcement/credentials"
	"github.com/runtimex/runtimex/internal/enforcement/inspect"
)

// executeResponse is what a successful enforced call returns.
//
// It carries the decision that authorized the call and the downstream status,
// and it states whether the credential was actually brokered — so a client can
// tell an enforced call from an advisory one rather than assuming.
type executeResponse struct {
	DecisionID     string `json:"decision_id"`
	Verdict        string `json:"verdict"`
	Executed       bool   `json:"executed"`
	Brokered       bool   `json:"brokered"`
	UpstreamStatus int    `json:"upstream_status,omitempty"`
	UpstreamBody   string `json:"upstream_body,omitempty"`

	// ResponseWithheld is true when the provider's response contained material
	// the agent must not receive (a secret or a card number). The action still
	// executed — Executed says so — only its response body is held back.
	ResponseWithheld bool `json:"response_withheld,omitempty"`
	// ResponseClassifications names what was found in the response, e.g.
	// "secret.api_key" or "pii.email". Never the content itself.
	ResponseClassifications []string `json:"response_classifications,omitempty"`

	Tool           string `json:"tool"`
	Operation      string `json:"operation"`
	ParametersHash string `json:"parameters_hash"`

	EvidenceSequence uint64 `json:"evidence_sequence"`
	EvidenceHash     string `json:"evidence_hash"`
}

// handleExecute is the enforcement path.
//
// Unlike /v1/decide, which returns a verdict for the caller to honour, this
// endpoint performs the downstream call itself using a RuntimeX-brokered
// credential. The agent never receives the credential, so a DENY is not a
// suggestion the agent can ignore — there is nothing for it to proceed with.
//
// This only holds for enrolled tools. For a tool RuntimeX holds no secret for,
// the honest answer is that enforcement is not configured, returned as a
// distinct status rather than silently falling back to an ambient credential.
func (s *Server) handleExecute(w http.ResponseWriter, r *http.Request) {
	if s.broker == nil || s.store == nil {
		writeError(w, http.StatusNotImplemented, "execution_not_configured",
			"this RuntimeX instance is decision-only; no credential broker is configured")
		return
	}

	ac, ok := s.authorizeRequest(w, r)
	if !ok {
		return
	}

	// Enforcement is per tool. A tool RuntimeX cannot broker for must not be
	// executed here under an ambient credential the agent smuggled in, because
	// that would defeat the entire point of the endpoint.
	if !s.store.Enrolled(ac.Tenant, ac.ToolName) {
		writeError(w, http.StatusConflict, "tool_not_enrolled",
			"this tool is not enrolled for brokered execution; RuntimeX is advisory for it")
		return
	}
	up, hasUpstream := s.upstreamFor(ac.Tenant, ac.ToolName)
	if !hasUpstream {
		writeError(w, http.StatusConflict, "no_upstream",
			"this tool is enrolled but has no execution adapter configured")
		return
	}

	out, err := s.pdp.Decide(r.Context(), ac)
	if err != nil {
		s.log.Error("decision failed", "error", err, "tenant", string(ac.Tenant))
		writeError(w, http.StatusServiceUnavailable, "decision_unavailable",
			"RuntimeX could not produce a decision")
		return
	}
	d := out.Decision

	// A non-permitting verdict ends here. The credential is never brokered, so
	// the agent has nothing to fall back on. This is the line between advisory
	// and enforcement.
	if !d.PermitsExecution() {
		s.log.Info("execution refused",
			"decision_id", d.ID, "tenant", string(d.Tenant),
			"action", d.Qualified(), "verdict", string(d.Verdict),
			"reasons", codes(d), "sequence", out.Record.Sequence)
		writeJSON(w, http.StatusOK, executeResponse{
			DecisionID:       d.ID,
			Verdict:          string(d.Verdict),
			Executed:         false,
			Tool:             d.ToolName,
			Operation:        d.Operation,
			ParametersHash:   d.ParametersHash,
			EvidenceSequence: out.Record.Sequence,
			EvidenceHash:     out.Record.Hash,
		})
		return
	}

	// Apply the obligations RuntimeX can enforce before the call. An obligation
	// that cannot be applied is a hard failure, not a warning: proceeding would
	// execute a stronger action than was authorized.
	enforced, err := applyObligations(ac, d.Obligations)
	if err != nil {
		s.log.Error("obligation application failed", "decision_id", d.ID, "error", err)
		writeError(w, http.StatusUnprocessableEntity, "obligation_failed",
			"a required obligation could not be applied")
		return
	}

	res, cap, err := credentials.Execute(r.Context(), s.broker, up, enforced, d, CapabilityTTL)
	if err != nil {
		if errors.Is(err, credentials.ErrNotBrokered) {
			// Enrolled a moment ago, not brokerable now: treat as unavailable
			// rather than falling back to an ambient credential.
			writeError(w, http.StatusServiceUnavailable, "broker_unavailable",
				"the brokered credential could not be issued")
			return
		}
		s.log.Error("upstream call failed", "decision_id", d.ID, "error", err)
		writeError(w, http.StatusBadGateway, "upstream_failed", "the downstream call failed")
		return
	}

	// Screen the provider's response before it reaches the agent. The agent's
	// context is exactly where injected instructions and exfiltration meet, so
	// a credential or card number a provider returns must not land there.
	body := string(res.Body)
	classes := s.responses.ScanText(body)
	withheld := mustWithhold(classes)
	if withheld {
		body = ""
	}

	s.log.Info("execution",
		"decision_id", d.ID, "tenant", string(d.Tenant),
		"action", d.Qualified(), "verdict", string(d.Verdict),
		"brokered", cap.Brokered, "upstream_status", res.Status,
		"response_withheld", withheld, "response_classes", classes,
		"sequence", out.Record.Sequence)

	writeJSON(w, http.StatusOK, executeResponse{
		DecisionID:              d.ID,
		Verdict:                 string(d.Verdict),
		Executed:                true,
		Brokered:                cap.Brokered,
		UpstreamStatus:          res.Status,
		UpstreamBody:            body,
		ResponseWithheld:        withheld,
		ResponseClassifications: classes,
		Tool:                    d.ToolName,
		Operation:               d.Operation,
		ParametersHash:          d.ParametersHash,
		EvidenceSequence:        out.Record.Sequence,
		EvidenceHash:            out.Record.Hash,
	})
}

// mustWithhold reports whether a response carrying these classifications must
// not be shown to the agent: any secret, or a payment card number. Other PII
// (an email address in a customer record) is routine in legitimate responses,
// so it is flagged rather than withheld.
func mustWithhold(classes []string) bool {
	for _, c := range classes {
		if strings.HasPrefix(c, "secret.") || c == inspect.ClassCard {
			return true
		}
	}
	return false
}

// applyObligations enforces the obligations attached to a permitting decision,
// returning a contract that reflects them.
//
// Redaction removes a parameter before it is forwarded; a constraint caps a
// numeric parameter. Both mutate the parameters, so the returned contract's
// hash is recomputed — the downstream sees exactly what the obligations
// produced, and the record still attests to the originally authorized payload.
func applyObligations(ac actioncontract.ActionContract, obs []decision.Obligation) (actioncontract.ActionContract, error) {
	if len(obs) == 0 {
		return ac, nil
	}

	params, err := decodeParams(ac)
	if err != nil {
		return actioncontract.ActionContract{}, err
	}

	for _, o := range obs {
		switch o.Kind {
		case decision.ObligationRedact:
			for _, path := range o.Paths {
				deleteParam(params, path)
			}
		case decision.ObligationConstrainParameter:
			if err := capParam(params, o.Path, o.Max); err != nil {
				return actioncontract.ActionContract{}, err
			}
		case decision.ObligationRequireApproval:
			// Should never reach a permitting decision; guarded for safety.
			return actioncontract.ActionContract{}, errors.New("approval obligation on a permitting decision")
		default:
			return actioncontract.ActionContract{}, errors.New("unknown obligation kind: " + string(o.Kind))
		}
	}

	return rebuildContract(ac, params)
}
