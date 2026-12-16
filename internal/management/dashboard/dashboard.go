// Package dashboard serves RuntimeX's read-only operator dashboard.
//
// It shows real decisions only: everything on screen is computed from the
// hash-chained evidence log on each request — there is no separate store, no
// cache, and no sample data. Every row carries its evidence sequence and hash,
// so any number shown can be traced to the verifiable records behind it.
//
// # Security
//
//   - Access requires a control-plane key; data-plane (agent) keys are refused.
//     The key's tenant scopes everything: a tenant sees only its own decisions
//     and the integrity of its own chain.
//   - The page is self-contained (embedded assets, no CDN) under a strict CSP,
//     and renders every value as text, never markup. Evidence fields such as
//     subject_id can originate with a caller, so they are treated as hostile.
//   - Parameters are never shown: the evidence log holds only their hash.
//
// It is part of the control plane and should listen on an operator-only
// address, never on the data-plane port agents reach.
package dashboard

import (
	"embed"
	"encoding/json"
	"errors"
	"io/fs"
	"net/http"
	"sort"
	"strings"
	"time"

	"github.com/chrisokeke147/runtimex/internal/enforcement/evidence"
	"github.com/chrisokeke147/runtimex/internal/enforcement/identity"
)

//go:embed static
var static embed.FS

// Options configures the dashboard.
type Options struct {
	Directory    *identity.Directory
	EvidencePath string
	// RecentLimit caps how many recent decisions are returned (default 100).
	RecentLimit int
}

// Server is the dashboard HTTP handler.
type Server struct {
	opts Options
}

// New builds a dashboard server.
func New(o Options) (*Server, error) {
	if o.Directory == nil {
		return nil, errors.New("dashboard: an identity directory is required")
	}
	if o.EvidencePath == "" {
		return nil, errors.New("dashboard: an evidence log path is required")
	}
	if o.RecentLimit <= 0 {
		o.RecentLimit = 100
	}
	return &Server{opts: o}, nil
}

// Handler returns the dashboard routes.
func (s *Server) Handler() http.Handler {
	sub, _ := fs.Sub(static, "static")
	files := http.FileServer(http.FS(sub))
	mux := http.NewServeMux()
	mux.HandleFunc("GET /api/summary", s.handleSummary)
	mux.Handle("GET /", files)
	return secure(mux)
}

// secure applies headers to every response: a strict CSP (self-hosted assets
// only, no inline script, no framing), no MIME sniffing, no referrer.
func secure(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("Content-Security-Policy", "default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; img-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'")
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("X-Frame-Options", "DENY")
		h.Set("Referrer-Policy", "no-referrer")
		next.ServeHTTP(w, r)
	})
}

// Row is one decision as the dashboard shows it. It deliberately omits the
// nonce, contract id and parameter hash: identifiers an operator does not need
// on screen.
type Row struct {
	Sequence    uint64   `json:"sequence"`
	DecidedAt   string   `json:"decided_at"`
	Agent       string   `json:"agent"`
	Subject     string   `json:"subject,omitempty"`
	Role        string   `json:"role,omitempty"`
	Action      string   `json:"action"`
	Verdict     string   `json:"verdict"`
	RiskScore   int      `json:"risk_score"`
	RiskBand    string   `json:"risk_band"`
	Reasons     []string `json:"reasons"`
	Policy      string   `json:"policy,omitempty"`
	DecisionID  string   `json:"decision_id"`
	HashPrefix  string   `json:"hash"`
	Blocked     bool     `json:"blocked"`
	Consequence bool     `json:"consequential"`
}

// Summary is the dashboard's view of one tenant.
type Summary struct {
	Tenant      string         `json:"tenant"`
	GeneratedAt string         `json:"generated_at"`
	Total       int            `json:"total"`
	Verdicts    map[string]int `json:"verdicts"`

	// ConsequentialBlocked counts DENY decisions on irreversible or sensitive
	// actions — the actions RuntimeX exists to stop.
	ConsequentialBlocked int `json:"consequential_blocked"`
	// UnverifiedSubjectAttempts counts decisions naming a subject RuntimeX could
	// not vouch for: a common signature of an agent asserting an identity.
	UnverifiedSubjectAttempts int `json:"unverified_subject_attempts"`

	TopReasons []Count `json:"top_reasons"`
	ByAgent    []Count `json:"by_agent"`

	Chain  ChainStatus `json:"chain"`
	Recent []Row       `json:"recent"`
}

// Count is a labelled tally.
type Count struct {
	Label string `json:"label"`
	N     int    `json:"n"`
}

// ChainStatus reports whether the tenant's evidence chain verifies.
type ChainStatus struct {
	OK      bool   `json:"ok"`
	Records int    `json:"records"`
	Head    string `json:"head,omitempty"`
	Problem string `json:"problem,omitempty"`
}

func (s *Server) handleSummary(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	raw, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
	if !ok {
		writeErr(w, http.StatusUnauthorized, "a control-plane key is required")
		return
	}
	key, err := s.opts.Directory.Authenticate(strings.TrimSpace(raw))
	if err != nil {
		writeErr(w, http.StatusUnauthorized, "a control-plane key is required")
		return
	}
	if key.Class != identity.KeyClassControlPlane {
		// An agent's key must not be able to read the decisions made about it.
		writeErr(w, http.StatusForbidden, "this view requires a control-plane key")
		return
	}

	all, err := evidence.ReadFile(s.opts.EvidencePath)
	if err != nil {
		writeErr(w, http.StatusServiceUnavailable, "the evidence log could not be read")
		return
	}
	var mine []evidence.Record
	for _, rec := range all {
		if rec.Tenant == string(key.Tenant) {
			mine = append(mine, rec)
		}
	}
	writeJSON(w, http.StatusOK, Summarize(string(key.Tenant), mine, s.opts.RecentLimit, time.Now()))
}

// Summarize computes the dashboard view from one tenant's evidence records.
func Summarize(tenant string, recs []evidence.Record, recentLimit int, now time.Time) Summary {
	sum := Summary{
		Tenant:      tenant,
		GeneratedAt: now.UTC().Format(time.RFC3339),
		Total:       len(recs),
		Verdicts:    map[string]int{},
	}

	// Integrity first: the chain is verified over exactly the records shown.
	sum.Chain = ChainStatus{OK: true, Records: len(recs)}
	if err := evidence.Verify(recs); err != nil {
		sum.Chain.OK = false
		sum.Chain.Problem = err.Error()
	}

	reasons := map[string]int{}
	agents := map[string]int{}
	sorted := append([]evidence.Record(nil), recs...)
	sort.Slice(sorted, func(i, j int) bool { return sorted[i].Sequence < sorted[j].Sequence })
	for _, rec := range sorted {
		sum.Verdicts[rec.Verdict]++
		agents[rec.AgentName]++
		for _, c := range rec.ReasonCodes {
			reasons[c]++
		}
		if rec.Assertion != "" && rec.Assertion != "runtimex_verified" && rec.SubjectID != "" {
			sum.UnverifiedSubjectAttempts++
		}
		if rec.Verdict == "DENY" && consequential(rec) {
			sum.ConsequentialBlocked++
		}
	}
	if n := len(sorted); n > 0 {
		sum.Chain.Head = shortHash(sorted[n-1].Hash)
	}
	sum.TopReasons = top(reasons, 8)
	sum.ByAgent = top(agents, 8)

	for i := len(sorted) - 1; i >= 0 && len(sum.Recent) < recentLimit; i-- {
		rec := sorted[i]
		sum.Recent = append(sum.Recent, Row{
			Sequence:    rec.Sequence,
			DecidedAt:   rec.DecidedAt,
			Agent:       rec.AgentName + "@" + rec.AgentVersion,
			Subject:     rec.SubjectID,
			Role:        rec.SubjectRole,
			Action:      rec.ToolName + "." + rec.Operation,
			Verdict:     rec.Verdict,
			RiskScore:   rec.RiskScore,
			RiskBand:    rec.RiskBand,
			Reasons:     rec.ReasonCodes,
			Policy:      rec.Policy,
			DecisionID:  rec.DecisionID,
			HashPrefix:  shortHash(rec.Hash),
			Blocked:     rec.Verdict == "DENY" || rec.Verdict == "REQUIRE_APPROVAL",
			Consequence: consequential(rec),
		})
	}
	return sum
}

// consequential reports whether a decision concerned an irreversible or
// sensitive action, judged from the reason codes RuntimeX recorded.
func consequential(rec evidence.Record) bool {
	for _, c := range rec.ReasonCodes {
		if c == "ACTION.IRREVERSIBLE" || c == "TOOL.SENSITIVITY" {
			return true
		}
	}
	return false
}

func top(m map[string]int, n int) []Count {
	out := make([]Count, 0, len(m))
	for k, v := range m {
		out = append(out, Count{Label: k, N: v})
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].N != out[j].N {
			return out[i].N > out[j].N
		}
		return out[i].Label < out[j].Label
	})
	if len(out) > n {
		out = out[:n]
	}
	return out
}

func shortHash(h string) string {
	if len(h) > 16 {
		return h[:16]
	}
	return h
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func writeErr(w http.ResponseWriter, status int, msg string) {
	writeJSON(w, status, map[string]string{"error": msg})
}
