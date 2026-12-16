// Package gateway is the HTTP enforcement entry point.
//
// It converts an authenticated request into an ActionContract, asks the PDP for
// a decision, and returns it. It holds no security logic of its own: every gate
// lives in the PDP, so an SDK calling Decide directly and a client calling this
// endpoint get identical answers.
//
// # Security boundary
//
//   - Tenant, agent, and agent version come from the API key. The request body
//     cannot name them, so a caller cannot act as another tenant or agent.
//   - subject_id is a lookup key, not an assertion. The role attached to the
//     principal is whatever RuntimeX's directory says it is.
//   - The nonce and expiry are generated server-side. A caller-supplied nonce
//     would let a caller opt out of replay protection by sending a fresh one
//     every time.
//   - Request bodies are size-capped, so a large payload cannot exhaust memory
//     on an unauthenticated path.
//   - Error responses carry a stable code and no internal detail.
//
// A denial is not an HTTP error. DENY and REQUIRE_APPROVAL are successful
// evaluations and return 200 with the decision, so a client cannot confuse
// "RuntimeX refused" with "RuntimeX was unreachable" — those call for opposite
// responses.
package gateway

import (
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"strings"
	"time"

	"github.com/chrisokeke147/runtimex/internal/core/actioncontract"
	"github.com/chrisokeke147/runtimex/internal/core/decision"
	"github.com/chrisokeke147/runtimex/internal/core/principal"
	"github.com/chrisokeke147/runtimex/internal/core/tool"
	"github.com/chrisokeke147/runtimex/internal/enforcement/approvals"
	"github.com/chrisokeke147/runtimex/internal/enforcement/credentials"
	"github.com/chrisokeke147/runtimex/internal/enforcement/identity"
	"github.com/chrisokeke147/runtimex/internal/enforcement/inspect"
	"github.com/chrisokeke147/runtimex/internal/enforcement/pdp"
)

// MaxBodyBytes caps a decision request. Parameters are arguments, not payloads.
const MaxBodyBytes = 1 << 20 // 1 MiB

// DefaultContractTTL is how long a generated contract stays valid.
const DefaultContractTTL = 5 * time.Minute

// CapabilityTTL bounds a brokered credential's life on the execute path.
//
// Short by design: a brokered credential is a single-action authorization, not
// a session. It only has to survive one downstream call.
const CapabilityTTL = 30 * time.Second

// ApprovalResolver resolves a completed approval into a recorded one. The
// approvals.Manager satisfies it; the interface keeps the gateway from
// depending on that package's concrete type.
type ApprovalResolver interface {
	Respond(requestID string, d approvals.Decision) error
}

// UpstreamResolver finds the execution adapter for a tenant's tool.
//
// It is tenant-scoped because tools are: two tenants may each register a tool
// named "wallet" that points at different providers, and a lookup by name alone
// would send one tenant's brokered credential to the other's endpoint.
type UpstreamResolver interface {
	Upstream(tenant principal.TenantID, toolName string) (credentials.Upstream, bool)
}

// ResponseInspector classifies a downstream response before it reaches the
// agent. It reports classifications only, never matched content.
type ResponseInspector interface {
	ScanText(s string) []string
}

// InboundChannel maps an inbound message (a sender identifier and the text they
// sent) to a pending approval request and verifies it. A concrete channel such
// as the WhatsApp adapter satisfies this structurally, so the gateway — which
// lives in the enforcement core — never imports an adapter.
type InboundChannel interface {
	VerifyInbound(from, body string) (requestID string, d approvals.Decision, matched bool)
}

// Server serves the data-plane API.
type Server struct {
	dir       *identity.Directory
	pdp       *pdp.PDP
	broker    credentials.Broker
	store     credentials.Store
	upstreams map[string]credentials.Upstream // by tool name, tenant-agnostic (dev seed)
	resolver  UpstreamResolver                // tenant-scoped; consulted first
	responses ResponseInspector
	taint     TaintMarker
	semantic  ContentQueue
	detector  *inspect.Detector
	approvals ApprovalResolver
	inbound   map[string]InboundChannel // channel name -> inbound handler
	validate  func(*http.Request) bool
	log       *slog.Logger
	nowFn     func() time.Time
	newID     func() string
	nonces    func() string
}

// Options configures a Server.
//
// Broker, Store and Upstreams are optional: without them the /v1/decide path
// works exactly as before, and /v1/execute reports that enforced execution is
// not configured. Supplying them is what turns RuntimeX from an advisory
// decision service into an enforcement boundary for enrolled tools.
//
// Approvals and Inbound are optional too: with them, the gateway exposes a
// per-channel inbound webhook so a human's reply resolves the approval it
// belongs to. InboundValidator, if set, authenticates the webhook (e.g. a
// provider signature) before it is processed.
type Options struct {
	Directory        *identity.Directory
	PDP              *pdp.PDP
	Broker           credentials.Broker
	Store            credentials.Store
	Upstreams        map[string]credentials.Upstream // tenant-agnostic; single-tenant/dev use only
	UpstreamResolver UpstreamResolver                // tenant-scoped; preferred
	// ResponseInspector screens provider responses on /v1/execute. Defaults to
	// the built-in secret/PII detector; inspection is on unless replaced.
	ResponseInspector ResponseInspector
	// Taint and Semantic enable POST /v1/inspect: content the agent read is
	// screened, and a finding makes later decisions in the session stricter.
	Taint            TaintMarker
	Semantic         ContentQueue
	Approvals        ApprovalResolver
	Inbound          map[string]InboundChannel
	InboundValidator func(*http.Request) bool
	Logger           *slog.Logger
	Now              func() time.Time
}

// New builds a Server.
func New(o Options) (*Server, error) {
	if o.Directory == nil {
		return nil, errors.New("gateway: identity directory is required")
	}
	if o.PDP == nil {
		return nil, errors.New("gateway: pdp is required")
	}
	s := &Server{
		dir:       o.Directory,
		pdp:       o.PDP,
		broker:    o.Broker,
		store:     o.Store,
		upstreams: o.Upstreams,
		resolver:  o.UpstreamResolver,
		responses: o.ResponseInspector,
		taint:     o.Taint,
		semantic:  o.Semantic,
		detector:  inspect.New(),
		approvals: o.Approvals,
		inbound:   o.Inbound,
		validate:  o.InboundValidator,
		log:       o.Logger,
		nowFn:     o.Now,
		newID:     func() string { return "act_" + pdp.NewNonce() },
		nonces:    pdp.NewNonce,
	}
	if s.log == nil {
		s.log = slog.Default()
	}
	if s.nowFn == nil {
		s.nowFn = time.Now
	}
	if s.responses == nil {
		s.responses = inspect.New()
	}
	return s, nil
}

// upstreamFor finds the adapter for a tenant's tool: the tenant-scoped resolver
// first, then the tenant-agnostic map.
func (s *Server) upstreamFor(tenant principal.TenantID, toolName string) (credentials.Upstream, bool) {
	if s.resolver != nil {
		if up, ok := s.resolver.Upstream(tenant, toolName); ok {
			return up, true
		}
	}
	up, ok := s.upstreams[toolName]
	return up, ok
}

// Handler returns the HTTP routes.
func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("POST /v1/decide", s.handleDecide)
	mux.HandleFunc("POST /v1/execute", s.handleExecute)
	mux.HandleFunc("POST /v1/inspect", s.handleInspect)
	mux.HandleFunc("POST /v1/channels/{channel}/inbound", s.handleInbound)
	mux.HandleFunc("GET /healthz", s.handleHealth)
	mux.HandleFunc("GET /readyz", s.handleHealth)
	return mux
}

// decideRequest is the wire form of a decision request.
//
// There is deliberately no tenant, agent, role, nonce, or risk field: each of
// those is established by RuntimeX, and accepting them here would let a caller
// assert what it is supposed to be constrained by.
type decideRequest struct {
	Tool      string `json:"tool"`
	Operation string `json:"operation"`
	Resource  struct {
		Type string `json:"type"`
		ID   string `json:"id"`
	} `json:"resource"`
	Parameters json.RawMessage `json:"parameters"`

	SubjectID string `json:"subject_id"`
	Session   string `json:"session"`

	Destination   string `json:"destination"`
	Environment   string `json:"environment"`
	CorrelationID string `json:"correlation_id"`

	// Context sources let a caller declare where the agent's input came from.
	// Marking a source untrusted is what arms the untrusted-content rules; the
	// SDK sets it by default for anything externally sourced.
	Sources []struct {
		URI       string `json:"uri"`
		Kind      string `json:"kind"`
		Untrusted bool   `json:"untrusted"`
	} `json:"sources"`
}

// decideResponse is the wire form of a decision.
//
// Parameters appear only as a hash, so a response cannot leak content back to a
// caller that did not already have it.
type decideResponse struct {
	DecisionID  string   `json:"decision_id"`
	Verdict     string   `json:"verdict"`
	Allowed     bool     `json:"allowed"`
	Reasons     []reason `json:"reasons"`
	Risk        riskView `json:"risk"`
	Obligations []obView `json:"obligations,omitempty"`
	Approval    *appView `json:"approval,omitempty"`

	Tool           string `json:"tool"`
	Operation      string `json:"operation"`
	ParametersHash string `json:"parameters_hash"`

	PolicyBundle  string `json:"policy_bundle"`
	EngineVersion string `json:"engine_version"`
	Sequence      uint64 `json:"evidence_sequence"`
	PrevHash      string `json:"evidence_prev_hash"`
	Hash          string `json:"evidence_hash"`

	DecidedAt   string `json:"decided_at"`
	EvaluatedUS int64  `json:"evaluated_micros"`
}

type reason struct {
	Code   string `json:"code"`
	Detail string `json:"detail,omitempty"`
	Policy string `json:"policy,omitempty"`
	Weight int    `json:"risk_weight,omitempty"`
}

type riskView struct {
	Score int    `json:"score"`
	Band  string `json:"band"`
}

type obView struct {
	Kind   string   `json:"kind"`
	Paths  []string `json:"paths,omitempty"`
	Path   string   `json:"path,omitempty"`
	Max    int64    `json:"max,omitempty"`
	Reason string   `json:"reason,omitempty"`
}

type appView struct {
	Approvers []string `json:"approvers"`
	Channel   string   `json:"channel"`
	TimeoutMS int64    `json:"timeout_ms"`
	OnTimeout string   `json:"on_timeout"`
	Reauth    bool     `json:"require_reauth"`
}

// authorizeRequest authenticates the caller and builds a validated
// ActionContract, or writes an error response and returns ok=false.
//
// Both /v1/decide and /v1/execute go through it, so the two endpoints agree on
// exactly what a request means and how identity is resolved. Any divergence
// would be a place for one path to be more permissive than the other.
func (s *Server) authorizeRequest(w http.ResponseWriter, r *http.Request) (actioncontract.ActionContract, bool) {
	key, err := s.authenticate(r)
	if err != nil {
		writeError(w, http.StatusUnauthorized, "unauthenticated", "a valid API key is required")
		return actioncontract.ActionContract{}, false
	}
	if key.Class != identity.KeyClassDataPlane {
		// A control-plane key must not be usable to drive agent traffic, and a
		// data-plane key must not be usable to change policy. Separating them
		// is what stops a leaked agent key from rewriting its own constraints.
		writeError(w, http.StatusForbidden, "wrong_key_class", "this endpoint requires a data-plane key")
		return actioncontract.ActionContract{}, false
	}

	var req decideRequest
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, MaxBodyBytes))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_request", "request body could not be parsed")
		return actioncontract.ActionContract{}, false
	}

	params, err := actioncontract.ParametersFromJSON(req.Parameters)
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid_parameters", "parameters must be a JSON object")
		return actioncontract.ActionContract{}, false
	}

	p := s.dir.Resolve(key, req.SubjectID, req.Session)

	ac, err := actioncontract.New(
		actioncontract.ID(s.newID()),
		p,
		tool.ID(req.Tool),
		req.Tool,
		req.Operation,
		actioncontract.Resource{Type: req.Resource.Type, ID: req.Resource.ID},
		params,
		s.nowFn(),
		DefaultContractTTL,
		s.nonces(),
	)
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid_action", "the action could not be normalized")
		return actioncontract.ActionContract{}, false
	}
	ac.Destination = req.Destination
	ac.Context.Environment = req.Environment
	ac.CorrelationID = req.CorrelationID
	for _, src := range req.Sources {
		ac.Context.Provenance = append(ac.Context.Provenance, actioncontract.Source{
			URI: src.URI, Kind: src.Kind, Untrusted: src.Untrusted,
		})
	}
	return ac, true
}

func (s *Server) handleDecide(w http.ResponseWriter, r *http.Request) {
	ac, ok := s.authorizeRequest(w, r)
	if !ok {
		return
	}

	out, err := s.pdp.Decide(r.Context(), ac)
	if err != nil {
		// RuntimeX could not decide. This is not a denial: the client must be
		// able to tell the two apart, because an outage and a refusal call for
		// opposite responses.
		s.log.Error("decision failed", "error", err, "tenant", string(ac.Tenant))
		writeError(w, http.StatusServiceUnavailable, "decision_unavailable",
			"RuntimeX could not produce a decision")
		return
	}

	s.log.Info("decision",
		"decision_id", out.Decision.ID,
		"tenant", string(out.Decision.Tenant),
		"agent", out.Decision.Principal.Agent.Name,
		"action", out.Decision.Qualified(),
		"verdict", string(out.Decision.Verdict),
		"risk", out.Decision.Risk.Score,
		"reasons", codes(out.Decision),
		"sequence", out.Record.Sequence,
		"micros", out.Decision.EvaluatedIn.Microseconds(),
	)

	writeJSON(w, http.StatusOK, toResponse(out))
}

func (s *Server) handleHealth(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
}

func (s *Server) authenticate(r *http.Request) (identity.Key, error) {
	h := r.Header.Get("Authorization")
	if after, ok := strings.CutPrefix(h, "Bearer "); ok {
		return s.dir.Authenticate(strings.TrimSpace(after))
	}
	if k := r.Header.Get("X-RuntimeX-Key"); k != "" {
		return s.dir.Authenticate(strings.TrimSpace(k))
	}
	return identity.Key{}, identity.ErrUnauthenticated
}

func toResponse(out pdp.Outcome) decideResponse {
	d := out.Decision
	resp := decideResponse{
		DecisionID:     d.ID,
		Verdict:        string(d.Verdict),
		Allowed:        d.PermitsExecution(),
		Risk:           riskView{Score: d.Risk.Score, Band: string(d.Risk.Band)},
		Tool:           d.ToolName,
		Operation:      d.Operation,
		ParametersHash: d.ParametersHash,
		PolicyBundle:   d.Proof.PolicyBundleDigest,
		EngineVersion:  d.Proof.EngineVersion,
		Sequence:       out.Record.Sequence,
		PrevHash:       out.Record.PrevHash,
		Hash:           out.Record.Hash,
		DecidedAt:      d.DecidedAt.Format(time.RFC3339Nano),
		EvaluatedUS:    d.EvaluatedIn.Microseconds(),
	}
	for _, rs := range d.Reasons {
		resp.Reasons = append(resp.Reasons, reason{
			Code: string(rs.Code), Detail: rs.Detail, Policy: rs.Policy, Weight: rs.RiskWeight,
		})
	}
	for _, o := range d.Obligations {
		if o.Kind == decision.ObligationRequireApproval {
			continue // surfaced separately as Approval
		}
		resp.Obligations = append(resp.Obligations, obView{
			Kind: string(o.Kind), Paths: o.Paths, Path: o.Path, Max: o.Max, Reason: o.Reason,
		})
	}
	if req, ok := d.ApprovalRequirement(); ok {
		resp.Approval = &appView{
			Approvers: req.Approvers,
			Channel:   req.Channel,
			TimeoutMS: req.Timeout.Milliseconds(),
			OnTimeout: string(req.OnTimeout),
			Reauth:    req.RequireReauth,
		}
	}
	return resp
}

func codes(d decision.Decision) []string {
	out := make([]string, 0, len(d.Reasons))
	for _, c := range d.ReasonCodes() {
		out = append(out, string(c))
	}
	return out
}

type errorBody struct {
	Error struct {
		Code    string `json:"code"`
		Message string `json:"message"`
	} `json:"error"`
}

func writeError(w http.ResponseWriter, status int, code, msg string) {
	var b errorBody
	b.Error.Code = code
	b.Error.Message = msg
	writeJSON(w, status, b)
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}
