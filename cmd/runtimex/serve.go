package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"syscall"
	"time"

	"github.com/chrisokeke147/runtimex/internal/adapters/redisreplay"
	"github.com/chrisokeke147/runtimex/internal/adapters/redistaint"
	"github.com/chrisokeke147/runtimex/internal/core/actioncontract"
	"github.com/chrisokeke147/runtimex/internal/core/principal"
	"github.com/chrisokeke147/runtimex/internal/core/tool"
	"github.com/chrisokeke147/runtimex/internal/enforcement/credentials"
	"github.com/chrisokeke147/runtimex/internal/enforcement/evidence"
	"github.com/chrisokeke147/runtimex/internal/enforcement/gateway"
	"github.com/chrisokeke147/runtimex/internal/enforcement/identity"
	"github.com/chrisokeke147/runtimex/internal/enforcement/inspect"
	"github.com/chrisokeke147/runtimex/internal/enforcement/pdp"
	"github.com/chrisokeke147/runtimex/internal/enforcement/policy"
	"github.com/chrisokeke147/runtimex/internal/enforcement/taint"
	"github.com/chrisokeke147/runtimex/internal/enforcement/tools"
	"github.com/chrisokeke147/runtimex/internal/persistence"
	"github.com/redis/go-redis/v9"
)

// cmdServe runs the enforcement gateway.
func cmdServe(args []string, out, errOut io.Writer) error {
	fs := newFlagSet("serve", out)
	addr := fs.String("addr", "127.0.0.1:8080", "listen address")
	packsDir := fs.String("packs", "policies", "directory to load policy packs from")
	evidencePath := fs.String("evidence", "runtimex-evidence.log", "path to the evidence chain log")
	dbPath := fs.String("db", "", "SQLite file for durable state; in-memory (lost on restart) when empty")
	redisAddr := fs.String("redis", "", "Redis address for a shared replay cache and session-taint store; in-process (single-instance) when empty")
	taintFailOpen := fs.Bool("taint-fail-open", false, "with -redis: treat an unreachable taint store as untainted (default: tainted, so sensitive actions need approval)")
	seed := fs.String("seed", "", "seed a development scenario (\"try-wallet\"); no seeding when empty")
	if err := fs.Parse(args); err != nil {
		return err
	}

	logger := slog.New(slog.NewJSONHandler(errOut, &slog.HandlerOptions{Level: slog.LevelInfo}))

	engine, err := loadEngine(*packsDir)
	if err != nil {
		return err
	}
	if warnings := engine.Lint(); len(warnings) > 0 {
		// Lint warnings are surfaced at startup rather than buried in a
		// separate command: a shadowed or blanket rule is a live gap, and an
		// operator who never runs the linter is exactly who needs to see it.
		for _, w := range warnings {
			logger.Warn("policy lint", "warning", w)
		}
	}

	writer, err := evidence.Open(*evidencePath)
	if err != nil {
		return err
	}
	defer writer.Close()

	// Storage: durable when -db is given, in-memory otherwise. The enforcement
	// logic is identical either way; only where the bytes live changes.
	var (
		registry  *tools.Registry
		dir       *identity.Directory
		approvals approvalStore
		store     credentials.Store
		enroller  secretEnroller
		durable   *persistence.DB // nil when state is in-memory
	)
	upstreams := map[string]credentials.Upstream{}

	if *dbPath != "" {
		db, err := persistence.Open(*dbPath)
		if err != nil {
			return err
		}
		defer db.Close()
		registry = tools.NewRegistryWithBackend(db.ToolBackend())
		dir = identity.NewDirectoryWithBackend(db.IdentityBackend())
		approvals = db.ApprovalStore()
		durable = db
		ss := db.SecretStore()
		store, enroller = ss, ss
		fmt.Fprintf(out, "durable state at %s\n", *dbPath)
	} else {
		registry = tools.NewRegistry()
		dir = identity.NewDirectory()
		approvals = pdp.NewMemoryApprovals()
		ss := credentials.NewStaticStore()
		store, enroller = ss, ss
		fmt.Fprintln(out, "in-memory state (use -db to persist across restarts)")
	}

	if *seed != "" {
		if *seed != "try-wallet" {
			return fmt.Errorf("serve: unknown seed %q", *seed)
		}
		if err := seedTryWallet(out, registry, dir, enroller, upstreams); err != nil {
			return err
		}
	}

	// Replay cache: shared via Redis when -redis is given, in-process otherwise.
	// A shared cache is what makes replay protection hold across multiple
	// gateway instances behind a load balancer.
	var replayCache pdp.ReplayCache
	// Session taint: content flagged at /v1/inspect makes the session's later
	// decisions stricter. Shared via Redis with -redis, so every instance sees
	// every taint; per process otherwise. See docs/injection.md.
	var taints taintStore = taint.New()
	if *redisAddr != "" {
		client := redis.NewClient(&redis.Options{Addr: *redisAddr})
		if err := client.Ping(context.Background()).Err(); err != nil {
			return fmt.Errorf("serve: cannot reach Redis at %s: %w", *redisAddr, err)
		}
		defer client.Close()
		replayCache = redisreplay.New(client, redisreplay.OnError(func(e error) {
			logger.Error("replay cache error (degraded to fail-open)", "error", e)
		}))
		taintOpts := []redistaint.Option{redistaint.OnError(func(e error) {
			logger.Error("session-taint store error", "error", e, "fail_open", *taintFailOpen)
		})}
		if *taintFailOpen {
			taintOpts = append(taintOpts, redistaint.FailOpen())
		}
		taints = redistaint.New(client, taintOpts...)
		fmt.Fprintf(out, "shared replay cache and session-taint store at %s\n", *redisAddr)
	}

	pdpOpts := pdp.Options{
		Registry:  registry,
		Engine:    engine,
		Evidence:  writer,
		Approvals: approvals,
		Inspector: inspect.New(),
		Taint:     taints,
	}
	if replayCache != nil {
		pdpOpts.Replay = replayCache
	}
	decider, err := pdp.New(pdpOpts)
	if err != nil {
		return err
	}

	// The enforcing broker is wired in only when secrets have been enrolled.
	// Without enrolled tools RuntimeX stays decision-only, and /v1/execute says
	// so rather than pretending to enforce.
	gwOpts := gateway.Options{Directory: dir, PDP: decider, Logger: logger, Taint: taints}
	screener, err := buildSemantic(taints, logger, out)
	if err != nil {
		return err
	}
	if screener != nil {
		gwOpts.Semantic = screener
		defer screener.Close()
	}
	if len(upstreams) > 0 || durable != nil {
		gwOpts.Broker = credentials.EnforcingBroker{Store: store}
		gwOpts.Store = store
		gwOpts.Upstreams = upstreams
	}
	if durable != nil {
		// Endpoints provisioned with `runtimex admin upstream set`, per tenant.
		gwOpts.UpstreamResolver = newDBUpstreams(durable, logger)
	}

	// The WhatsApp approval loop is enabled only when Twilio is configured via
	// environment. Absent that, REQUIRE_APPROVAL decisions are still produced
	// and recorded; nothing is dispatched, and the inbound webhook reports it is
	// not configured rather than pretending to work.
	mgr, inbound, validator, err := buildWhatsAppApprovals(approvals, durable, dir, out)
	if err != nil {
		return err
	}
	if mgr != nil {
		gwOpts.Approvals = mgr
		gwOpts.Inbound = inbound
		gwOpts.InboundValidator = validator
	}

	srv, err := gateway.New(gwOpts)
	if err != nil {
		return err
	}

	httpSrv := &http.Server{
		Addr:              *addr,
		Handler:           srv.Handler(),
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      30 * time.Second,
		IdleTimeout:       60 * time.Second,
	}

	fmt.Fprintf(out, "\nRuntimeX listening on http://%s\n", *addr)
	fmt.Fprintf(out, "policy bundle %s (%d rules)\n", engine.Bundle().Digest()[:16], engine.Bundle().RuleCount())
	fmt.Fprintf(out, "evidence log  %s\n\n", *evidencePath)

	errCh := make(chan error, 1)
	go func() {
		if err := httpSrv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			errCh <- err
		}
	}()

	done := make(chan struct{})
	defer close(done)
	if durable != nil {
		go pruneExpired(durable, logger, done)
	}

	stop := make(chan os.Signal, 1)
	signal.Notify(stop, os.Interrupt, syscall.SIGTERM)

	select {
	case err := <-errCh:
		return err
	case <-stop:
		fmt.Fprintln(out, "shutting down")
		return httpSrv.Close()
	}
}

// pruneInterval is how often expired approval state is swept.
const pruneInterval = time.Minute

// pruneExpired periodically deletes expired pending approvals and approval
// codes. It is housekeeping, not a control — expired state already cannot
// authorize anything — but approval codes carry the number they were sent to,
// and personal data should not outlive its purpose.
func pruneExpired(db *persistence.DB, logger *slog.Logger, done <-chan struct{}) {
	t := time.NewTicker(pruneInterval)
	defer t.Stop()
	for {
		select {
		case <-done:
			return
		case now := <-t.C:
			if _, err := db.PendingApprovalStore().DeleteExpired(now); err != nil {
				logger.Error("prune pending approvals", "error", err)
			}
			if _, err := db.ApprovalCodeStore().DeleteExpired(now); err != nil {
				logger.Error("prune approval codes", "error", err)
			}
		}
	}
}

func loadEngine(dir string) (*policy.Engine, error) {
	paths, err := findPacks(dir)
	if err != nil {
		return nil, err
	}
	if len(paths) == 0 {
		return nil, fmt.Errorf("serve: no policy packs found under %s", dir)
	}
	var packs []policy.Pack
	for _, p := range paths {
		data, err := os.ReadFile(filepath.Clean(p))
		if err != nil {
			return nil, fmt.Errorf("serve: cannot read %s: %w", p, err)
		}
		pack, err := policy.ParsePack(data)
		if err != nil {
			return nil, fmt.Errorf("serve: %s: %w", p, err)
		}
		packs = append(packs, pack)
	}
	return policy.NewEngine(packs...)
}

// Development credentials for the seeded scenario.
//
// These are fixed and printed on startup precisely so nobody mistakes them for
// production secrets. Seeding is opt-in via -seed and never runs by default.
const (
	seedTenant       = "ten_try"
	seedAgentKey     = "rtx_test_agent_0000000000000000"
	seedOperatorKey  = "rtx_test_operator_0000000000000"
	seedDriverID     = "usr_083"
	seedRiderID      = "usr_211"
	seedUnknownID    = "usr_999"
	seedWalletTool   = "wallet"
	seedAgentName    = "try-wallet-agent"
	seedAgentVersion = "1.4.2"
)

// secretEnroller is the subset of a secret store the seed needs: enrolling a
// downstream credential. Both the in-memory and durable stores satisfy it, so
// the seed works against either.
type secretEnroller interface {
	Enroll(tenant principal.TenantID, toolName, secret string) error
}

// approvalStore is both the PDP's read side (Granted) and the approvals
// Recorder's write side (Approve). Both the in-memory and durable approval
// stores satisfy it, so the same value serves the decision path and the
// approval loop.
type approvalStore interface {
	pdp.ApprovalStore
	Approve(tenant principal.TenantID, parametersHash string) error
}

// seedTryWallet registers the customer-zero scenario: one wallet tool, its
// capability grants, one agent key, and a subject directory.
//
// The subject directory is the identity-anchoring control made concrete: the
// driver's role lives here, on the server, and the agent can only supply a
// subject id to look up.
func seedTryWallet(
	out io.Writer,
	registry *tools.Registry,
	dir *identity.Directory,
	store secretEnroller,
	upstreams map[string]credentials.Upstream,
) error {
	wallet := tool.Tool{
		ID:     "tl_wallet",
		Name:   seedWalletTool,
		Source: "internal://try/wallet",
		Status: tool.StatusActive,
		Manifest: tool.Manifest{
			ToolName:    seedWalletTool,
			Description: "Wallet balance, top-up and withdrawal operations.",
			Operations: []tool.Operation{
				{
					Name:          "balance",
					Description:   "Read the current wallet balance.",
					Sensitivity:   tool.SensitivityLow,
					Reversibility: tool.ReversibilityReversible,
				},
				{
					Name:          "topup",
					Description:   "Add funds to a wallet.",
					Sensitivity:   tool.SensitivityMedium,
					Reversibility: tool.ReversibilityCompensable,
					// A compensable operation must name its remedy, so incident
					// response has a defined path rather than an improvised one.
					CompensatingOperation: "reverse_topup",
				},
				{
					Name:          "reverse_topup",
					Description:   "Reverse a previous top-up.",
					Sensitivity:   tool.SensitivityMedium,
					Reversibility: tool.ReversibilityReversible,
				},
				{
					Name:          "withdraw",
					Description:   "Withdraw funds from a wallet to a bank account.",
					Sensitivity:   tool.SensitivityCritical,
					Reversibility: tool.ReversibilityIrreversible,
				},
				{
					Name:          "transfer",
					Description:   "Transfer funds to another account.",
					Sensitivity:   tool.SensitivityCritical,
					Reversibility: tool.ReversibilityIrreversible,
				},
			},
		},
	}
	if err := registry.Register(seedTenant, wallet); err != nil {
		return err
	}

	// Capability grants. Note that both roles' agents share one agent identity:
	// the split between rider and driver is a policy decision keyed on the
	// verified subject role, not a separate credential. That is deliberate --
	// it means the security boundary does not depend on the application
	// choosing the right API key.
	for _, op := range []string{"balance", "topup", "reverse_topup", "withdraw", "transfer"} {
		if err := registry.Grant(tools.Grant{
			Tenant:    seedTenant,
			AgentName: seedAgentName,
			ToolName:  seedWalletTool,
			Operation: op,
		}); err != nil {
			return err
		}
	}

	if err := dir.AddKey(seedAgentKey, identity.Key{
		Class:        identity.KeyClassDataPlane,
		Tenant:       seedTenant,
		AgentID:      "agt_try_wallet",
		AgentName:    seedAgentName,
		AgentVersion: seedAgentVersion,
	}); err != nil {
		return err
	}
	if err := dir.AddKey(seedOperatorKey, identity.Key{
		Class:        identity.KeyClassControlPlane,
		Tenant:       seedTenant,
		AgentID:      "agt_operator",
		AgentName:    "operator",
		AgentVersion: "1.0.0",
	}); err != nil {
		return err
	}

	if err := dir.AddSubject(seedTenant, identity.Subject{
		ID: seedDriverID, Type: "user", Role: "driver",
		// Fictional (NANP 555-01xx is reserved for fiction), so the seed can
		// never message a real person.
		Contact: "+12025550183",
	}); err != nil {
		return err
	}
	if err := dir.AddSubject(seedTenant, identity.Subject{
		ID: seedRiderID, Type: "user", Role: "rider",
		Contact: "+12025550111",
	}); err != nil {
		return err
	}

	// Enroll the wallet secret so /v1/execute becomes an enforcement boundary
	// for it. The secret lives in RuntimeX; the seeded agent holds no wallet
	// credential of its own, which is the entire point of brokering.
	if err := store.Enroll(seedTenant, seedWalletTool, seedWalletSecret); err != nil {
		return err
	}
	upstreams[seedWalletTool] = demoUpstream{}

	fmt.Fprintf(out, `seeded development scenario "try-wallet"
  tenant        %s
  agent         %s@%s
  tool          %s (balance, topup, reverse_topup, withdraw, transfer)  [ENROLLED]
  subjects      %s=driver  %s=rider  (%s is deliberately absent)
  data key      %s
  operator key  %s

  The wallet tool is enrolled: its downstream secret is held by RuntimeX and
  brokered only on ALLOW, so POST /v1/execute is an enforcement boundary for it.
  These development credentials are fixed and printed on purpose. Seeding never
  runs unless -seed is given.

`, seedTenant, seedAgentName, seedAgentVersion, seedWalletTool,
		seedDriverID, seedRiderID, seedUnknownID, seedAgentKey, seedOperatorKey)

	return nil
}

const seedWalletSecret = "dev-wallet-downstream-secret"

// demoUpstream stands in for a payment rail in the seeded scenario. It echoes
// what it was authorized to do and confirms it received a brokered credential,
// without contacting anything real.
type demoUpstream struct{}

func (demoUpstream) Call(_ context.Context, ac actioncontract.ActionContract, cred string) (credentials.Result, error) {
	brokered := cred == seedWalletSecret
	body := fmt.Sprintf(`{"executed":%q,"credential_was_brokered":%t}`, ac.Qualified(), brokered)
	return credentials.Result{Status: 200, Body: []byte(body)}, nil
}

// taintStore is a session-taint store: in-process (taint.Store) or shared
// (redistaint.Store).
type taintStore interface {
	pdp.SessionTaint
	gateway.TaintMarker
}
