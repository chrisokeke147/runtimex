package gateway

import (
	"encoding/json"
	"net/http"
	"sort"

	"github.com/chrisokeke147/runtimex/internal/core/principal"
	"github.com/chrisokeke147/runtimex/internal/enforcement/identity"
	"github.com/chrisokeke147/runtimex/internal/enforcement/inspect"
	"github.com/chrisokeke147/runtimex/internal/enforcement/semantic"
	"github.com/chrisokeke147/runtimex/internal/enforcement/taint"
)

// TaintMarker records flagged content against a session or subject
// (taint.Store satisfies it).
type TaintMarker interface {
	Mark(tenant principal.TenantID, session, subject string, f taint.Finding)
}

// ContentQueue accepts content for asynchronous semantic screening
// (semantic.Screener satisfies it).
type ContentQueue interface {
	Submit(j semantic.Job) bool
}

// inspectRequest is content the agent read, submitted before it acts on it.
// There is no tenant field: the tenant is the API key's.
type inspectRequest struct {
	Session   string `json:"session"`
	SubjectID string `json:"subject_id"`
	Sources   []struct {
		URI  string `json:"uri"`
		Kind string `json:"kind"`
		Text string `json:"text"`
	} `json:"sources"`
}

type inspectFinding struct {
	URI     string   `json:"uri"`
	Classes []string `json:"classes"`
}

type inspectResponse struct {
	Findings []inspectFinding `json:"findings"`
	// Tainted reports whether this call flagged anything. Later decisions in
	// the session are then treated as triggered by untrusted content.
	Tainted bool `json:"tainted"`
	// Semantic is "queued", "disabled", or "dropped" (queue full).
	Semantic string `json:"semantic"`
}

// handleInspect screens content the agent has read.
//
// The deterministic injection detector runs inline (it is pattern matching,
// microseconds per kilobyte). Any finding taints the session and subject, so
// the agent's next consequential action is gated. If a semantic classifier is
// configured the content is also queued for it; that result arrives later and
// can only add a taint. Content is never stored and never echoed back.
func (s *Server) handleInspect(w http.ResponseWriter, r *http.Request) {
	key, err := s.authenticate(r)
	if err != nil {
		writeError(w, http.StatusUnauthorized, "unauthenticated", "a valid API key is required")
		return
	}
	if key.Class != identity.KeyClassDataPlane {
		writeError(w, http.StatusForbidden, "wrong_key_class", "this endpoint requires a data-plane key")
		return
	}
	if s.taint == nil {
		writeError(w, http.StatusNotImplemented, "inspection_not_configured", "content inspection is not configured on this instance")
		return
	}

	var req inspectRequest
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, MaxBodyBytes))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_request", "request body could not be parsed")
		return
	}
	if req.Session == "" && req.SubjectID == "" {
		writeError(w, http.StatusBadRequest, "invalid_request", "a session or subject_id is required so findings can be applied to later decisions")
		return
	}

	resp := inspectResponse{Findings: []inspectFinding{}, Semantic: "disabled"}
	queued, dropped := 0, 0
	for _, src := range req.Sources {
		var classes []string
		for _, c := range s.detector.ScanText(src.Text) {
			if inspect.IsInjection(c) {
				classes = append(classes, c)
			}
		}
		sort.Strings(classes)
		if len(classes) > 0 {
			resp.Tainted = true
			for _, c := range classes {
				s.taint.Mark(key.Tenant, req.Session, req.SubjectID, taint.Finding{
					Class: c, Source: src.URI, Origin: "deterministic",
				})
			}
			resp.Findings = append(resp.Findings, inspectFinding{URI: src.URI, Classes: classes})
		}
		if s.semantic != nil && src.Text != "" {
			if s.semantic.Submit(semantic.Job{
				Tenant: key.Tenant, Session: req.Session, Subject: req.SubjectID,
				Source: src.URI, Text: src.Text,
			}) {
				queued++
			} else {
				dropped++
			}
		}
	}
	switch {
	case s.semantic == nil:
	case dropped > 0:
		resp.Semantic = "dropped"
	case queued > 0:
		resp.Semantic = "queued"
	}

	s.log.Info("inspection",
		"tenant", string(key.Tenant), "sources", len(req.Sources),
		"tainted", resp.Tainted, "semantic", resp.Semantic)
	writeJSON(w, http.StatusOK, resp)
}
