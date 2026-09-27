package main

import (
	"bufio"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/runtimex/runtimex/internal/adapters/httpupstream"
	"github.com/runtimex/runtimex/internal/adapters/whatsapp"
	"github.com/runtimex/runtimex/internal/core/principal"
	"github.com/runtimex/runtimex/internal/core/tool"
	"github.com/runtimex/runtimex/internal/enforcement/identity"
	"github.com/runtimex/runtimex/internal/enforcement/tools"
	"github.com/runtimex/runtimex/internal/persistence"
)

// cmdAdmin provisions durable state: API keys, subjects, tools, grants and
// enrolled secrets. It is the production counterpart of `serve -seed`, which
// only ever creates the fixed development scenario.
//
// It writes the SQLite database `serve -db` reads, through the same Directory
// and Registry the gateway uses, so every validation the engine applies also
// applies here — a manifest the gateway would reject cannot be provisioned.
//
// Secrets never arrive as flags (they would land in shell history and the
// process list): a downstream secret is read from piped stdin, and an API key is
// generated here and shown exactly once.
func cmdAdmin(args []string, in io.Reader, out io.Writer) error {
	if len(args) == 0 {
		_, _ = io.WriteString(out, adminUsage)
		return errors.New("admin: no subcommand given")
	}
	sub, rest := args[0], args[1:]
	switch sub {
	case "key":
		return adminKey(rest, out)
	case "subject":
		return adminSubject(rest, out)
	case "tool":
		return adminTool(rest, out)
	case "grant":
		return adminGrant(rest, out)
	case "secret":
		return adminSecret(rest, in, out)
	case "upstream":
		return adminUpstream(rest, out)
	case "help", "-h", "--help":
		_, _ = io.WriteString(out, adminUsage)
		return nil
	default:
		_, _ = io.WriteString(out, adminUsage)
		return fmt.Errorf("admin: unknown subcommand %q", sub)
	}
}

const adminUsage = `Provision RuntimeX durable state (the database "serve -db" reads).

Usage:
  runtimex admin key create    -db FILE -tenant T -agent-name N -agent-version V [-agent-id ID] [-class data_plane|control_plane]
  runtimex admin subject set   -db FILE -tenant T -id ID -type TYPE [-role ROLE] [-contact +E164]
  runtimex admin tool register -db FILE -tenant T -manifest tool.json
  runtimex admin grant         -db FILE -tenant T -agent-name N -tool NAME -ops op1,op2
  runtimex admin secret enroll -db FILE -tenant T -tool NAME      (secret on stdin)
  runtimex admin upstream set  -db FILE -tenant T -tool NAME -url https://... [-auth-header H] [-auth-prefix P]

Examples:
  runtimex admin key create -db rtx.db -tenant ten_acme -agent-name payments-agent -agent-version 1.0.0
  printf '%s' "$WALLET_API_SECRET" | runtimex admin secret enroll -db rtx.db -tenant ten_acme -tool wallet
`

// openAdminDB parses the shared -db flag and opens the database.
func openAdminDB(path string) (*persistence.DB, error) {
	if strings.TrimSpace(path) == "" {
		return nil, errors.New("admin: -db is required")
	}
	return persistence.Open(path)
}

func requireFlags(pairs ...string) error {
	var missing []string
	for i := 0; i+1 < len(pairs); i += 2 {
		if strings.TrimSpace(pairs[i+1]) == "" {
			missing = append(missing, "-"+pairs[i])
		}
	}
	if len(missing) > 0 {
		return fmt.Errorf("admin: missing required flag(s): %s", strings.Join(missing, ", "))
	}
	return nil
}

// ---- keys ------------------------------------------------------------------

func adminKey(args []string, out io.Writer) error {
	if len(args) == 0 || args[0] != "create" {
		return errors.New(`admin key: expected "create"`)
	}
	fs := newFlagSet("admin key create", out)
	db := fs.String("db", "", "database file")
	tenant := fs.String("tenant", "", "tenant the key belongs to")
	agentName := fs.String("agent-name", "", "agent name policies match on")
	agentVersion := fs.String("agent-version", "", "agent version")
	agentID := fs.String("agent-id", "", "agent id (default agt_<agent-name>)")
	class := fs.String("class", string(identity.KeyClassDataPlane), "data_plane (agent traffic) or control_plane (operators)")
	if err := fs.Parse(args[1:]); err != nil {
		return err
	}
	if err := requireFlags("tenant", *tenant, "agent-name", *agentName, "agent-version", *agentVersion); err != nil {
		return err
	}
	kc := identity.KeyClass(*class)
	if kc != identity.KeyClassDataPlane && kc != identity.KeyClassControlPlane {
		return fmt.Errorf("admin: -class must be %s or %s", identity.KeyClassDataPlane, identity.KeyClassControlPlane)
	}
	id := *agentID
	if id == "" {
		id = "agt_" + *agentName
	}

	raw, err := newAPIKey(kc)
	if err != nil {
		return err
	}

	d, err := openAdminDB(*db)
	if err != nil {
		return err
	}
	defer d.Close()
	dir := identity.NewDirectoryWithBackend(d.IdentityBackend())
	if err := dir.AddKey(raw, identity.Key{
		Class:        kc,
		Tenant:       principal.TenantID(*tenant),
		AgentID:      principal.AgentID(id),
		AgentName:    *agentName,
		AgentVersion: *agentVersion,
	}); err != nil {
		return err
	}

	fmt.Fprintf(out, "created %s key for tenant %s, agent %s@%s\n\n  %s\n\n", kc, *tenant, *agentName, *agentVersion, raw)
	fmt.Fprintln(out, "Store it now in your secret manager. Only its SHA-256 digest is kept;")
	fmt.Fprintln(out, "it cannot be shown again. Lost keys are replaced, not recovered.")
	return nil
}

// newAPIKey generates 32 random bytes of key material. The class is visible in
// the prefix so a leaked key is recognisable at a glance in a log or a scanner.
func newAPIKey(kc identity.KeyClass) (string, error) {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return "", fmt.Errorf("admin: cannot generate key: %w", err)
	}
	prefix := "rtx_dp_"
	if kc == identity.KeyClassControlPlane {
		prefix = "rtx_cp_"
	}
	return prefix + hex.EncodeToString(b), nil
}

// ---- subjects ---------------------------------------------------------------

func adminSubject(args []string, out io.Writer) error {
	if len(args) == 0 || args[0] != "set" {
		return errors.New(`admin subject: expected "set"`)
	}
	fs := newFlagSet("admin subject set", out)
	db := fs.String("db", "", "database file")
	tenant := fs.String("tenant", "", "tenant")
	id := fs.String("id", "", "subject id your application passes as subject_id")
	typ := fs.String("type", "", `subject type, e.g. "user"`)
	role := fs.String("role", "", "role policies match on (the only role RuntimeX will vouch for)")
	contact := fs.String("contact", "", "E.164 number approval codes are sent to, e.g. +2348012345678")
	if err := fs.Parse(args[1:]); err != nil {
		return err
	}
	if err := requireFlags("tenant", *tenant, "id", *id, "type", *typ); err != nil {
		return err
	}
	c := strings.TrimSpace(*contact)
	if c != "" && !whatsapp.ValidNumber(c) {
		return errors.New("admin: -contact must be an E.164 number such as +2348012345678")
	}

	d, err := openAdminDB(*db)
	if err != nil {
		return err
	}
	defer d.Close()
	dir := identity.NewDirectoryWithBackend(d.IdentityBackend())
	if err := dir.AddSubject(principal.TenantID(*tenant), identity.Subject{
		ID: principal.SubjectID(*id), Type: *typ, Role: *role, Contact: c,
	}); err != nil {
		return err
	}
	contactNote := "no contact"
	if c != "" {
		contactNote = "contact registered"
	}
	fmt.Fprintf(out, "subject %s in %s: type=%s role=%q, %s\n", *id, *tenant, *typ, *role, contactNote)
	return nil
}

// ---- tools -----------------------------------------------------------------

// toolFile is the on-disk manifest format. Sensitivity and reversibility are
// named, not numbered, so a manifest is reviewable by a human.
type toolFile struct {
	ID          string          `json:"id"`
	Name        string          `json:"name"`
	Source      string          `json:"source"`
	Description string          `json:"description"`
	Operations  []operationFile `json:"operations"`
}

type operationFile struct {
	Name                  string          `json:"name"`
	Description           string          `json:"description"`
	Sensitivity           string          `json:"sensitivity"`
	Reversibility         string          `json:"reversibility"`
	CompensatingOperation string          `json:"compensating_operation,omitempty"`
	ParamSchema           json.RawMessage `json:"param_schema,omitempty"`
}

func parseToolFile(data []byte) (tool.Tool, error) {
	dec := json.NewDecoder(strings.NewReader(string(data)))
	dec.DisallowUnknownFields() // a typo'd field must not silently drop a constraint
	var f toolFile
	if err := dec.Decode(&f); err != nil {
		return tool.Tool{}, fmt.Errorf("admin: manifest is not valid: %w", err)
	}
	t := tool.Tool{
		ID:     tool.ID(f.ID),
		Name:   f.Name,
		Source: f.Source,
		Status: tool.StatusActive,
		Manifest: tool.Manifest{
			ToolName:    f.Name,
			Description: f.Description,
		},
	}
	for _, o := range f.Operations {
		sens, err := tool.ParseSensitivity(o.Sensitivity)
		if err != nil {
			return tool.Tool{}, fmt.Errorf("admin: operation %q: %w", o.Name, err)
		}
		rev, err := tool.ParseReversibility(o.Reversibility)
		if err != nil {
			return tool.Tool{}, fmt.Errorf("admin: operation %q: %w", o.Name, err)
		}
		t.Operations = append(t.Operations, tool.Operation{
			Name:                  o.Name,
			Description:           o.Description,
			Sensitivity:           sens,
			Reversibility:         rev,
			CompensatingOperation: o.CompensatingOperation,
			ParamSchema:           []byte(o.ParamSchema),
		})
	}
	return t, nil
}

func adminTool(args []string, out io.Writer) error {
	if len(args) == 0 || args[0] != "register" {
		return errors.New(`admin tool: expected "register"`)
	}
	fs := newFlagSet("admin tool register", out)
	db := fs.String("db", "", "database file")
	tenant := fs.String("tenant", "", "tenant")
	manifest := fs.String("manifest", "", "path to the tool manifest (JSON)")
	if err := fs.Parse(args[1:]); err != nil {
		return err
	}
	if err := requireFlags("tenant", *tenant, "manifest", *manifest); err != nil {
		return err
	}
	data, err := os.ReadFile(filepath.Clean(*manifest))
	if err != nil {
		return fmt.Errorf("admin: cannot read manifest: %w", err)
	}
	t, err := parseToolFile(data)
	if err != nil {
		return err
	}

	d, err := openAdminDB(*db)
	if err != nil {
		return err
	}
	defer d.Close()
	reg := tools.NewRegistryWithBackend(d.ToolBackend())
	if err := reg.Register(principal.TenantID(*tenant), t); err != nil {
		return err
	}
	fmt.Fprintf(out, "registered tool %s in %s: %d operation(s), manifest digest %s\n",
		t.Name, *tenant, len(t.Operations), t.Manifest.ComputeDigest()[:16])
	fmt.Fprintln(out, "The digest is pinned: any later change to this manifest must be re-registered here.")
	return nil
}

// ---- grants ----------------------------------------------------------------

func adminGrant(args []string, out io.Writer) error {
	fs := newFlagSet("admin grant", out)
	db := fs.String("db", "", "database file")
	tenant := fs.String("tenant", "", "tenant")
	agentName := fs.String("agent-name", "", "agent receiving the capability")
	toolName := fs.String("tool", "", "tool name")
	ops := fs.String("ops", "", "comma-separated operations to grant")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if err := requireFlags("tenant", *tenant, "agent-name", *agentName, "tool", *toolName, "ops", *ops); err != nil {
		return err
	}

	d, err := openAdminDB(*db)
	if err != nil {
		return err
	}
	defer d.Close()
	reg := tools.NewRegistryWithBackend(d.ToolBackend())
	var granted []string
	for _, op := range strings.Split(*ops, ",") {
		op = strings.TrimSpace(op)
		if op == "" {
			continue
		}
		if err := reg.Grant(tools.Grant{
			Tenant: principal.TenantID(*tenant), AgentName: *agentName, ToolName: *toolName, Operation: op,
		}); err != nil {
			return err
		}
		granted = append(granted, op)
	}
	if len(granted) == 0 {
		return errors.New("admin: -ops named no operations")
	}
	fmt.Fprintf(out, "granted %s on %s to %s in %s\n", strings.Join(granted, ","), *toolName, *agentName, *tenant)
	fmt.Fprintln(out, "A grant is a capability, not a permission: policy still decides every call.")
	return nil
}

// ---- secrets ---------------------------------------------------------------

func adminSecret(args []string, in io.Reader, out io.Writer) error {
	if len(args) == 0 || args[0] != "enroll" {
		return errors.New(`admin secret: expected "enroll"`)
	}
	fs := newFlagSet("admin secret enroll", out)
	db := fs.String("db", "", "database file")
	tenant := fs.String("tenant", "", "tenant")
	toolName := fs.String("tool", "", "tool whose downstream secret this is")
	if err := fs.Parse(args[1:]); err != nil {
		return err
	}
	if err := requireFlags("tenant", *tenant, "tool", *toolName); err != nil {
		return err
	}
	// Refuse an interactive terminal: typed input is echoed to the screen, and a
	// secret that has been displayed has been disclosed.
	if f, ok := in.(*os.File); ok {
		if st, err := f.Stat(); err == nil && st.Mode()&os.ModeCharDevice != 0 {
			return errors.New("admin: refusing to read a secret from an interactive terminal (typed input echoes); pipe it on stdin instead")
		}
	}
	secret, err := bufio.NewReader(io.LimitReader(in, 64*1024)).ReadString('\n')
	if err != nil && !errors.Is(err, io.EOF) {
		return fmt.Errorf("admin: cannot read secret: %w", err)
	}
	secret = strings.TrimRight(secret, "\r\n")
	if strings.TrimSpace(secret) == "" {
		return errors.New("admin: no secret on stdin")
	}

	d, err := openAdminDB(*db)
	if err != nil {
		return err
	}
	defer d.Close()
	if err := d.SecretStore().Enroll(principal.TenantID(*tenant), *toolName, secret); err != nil {
		return err
	}
	// Never echo the secret, its length, or a fragment of it.
	fmt.Fprintf(out, "enrolled a downstream secret for tool %s in %s\n", *toolName, *tenant)
	fmt.Fprintln(out, "Remove this credential from every agent: RuntimeX can only enforce what the agent cannot reach directly.")
	return nil
}

// ---- upstreams -------------------------------------------------------------

func adminUpstream(args []string, out io.Writer) error {
	if len(args) == 0 || args[0] != "set" {
		return errors.New(`admin upstream: expected "set"`)
	}
	fs := newFlagSet("admin upstream set", out)
	db := fs.String("db", "", "database file")
	tenant := fs.String("tenant", "", "tenant")
	toolName := fs.String("tool", "", "enrolled tool this endpoint executes")
	rawURL := fs.String("url", "", "https endpoint; may contain {operation}")
	header := fs.String("auth-header", "", `header carrying the credential (default "Authorization")`)
	prefix := fs.String("auth-prefix", "", `credential prefix (default "Bearer " for Authorization, none otherwise)`)
	insecure := fs.Bool("allow-insecure-http", false, "permit http:// to a loopback host, for local development only")
	if err := fs.Parse(args[1:]); err != nil {
		return err
	}
	if err := requireFlags("tenant", *tenant, "tool", *toolName, "url", *rawURL); err != nil {
		return err
	}
	// Validate exactly as serve will, so a bad endpoint is refused now rather
	// than on the first authorized payment.
	cfg := httpupstream.Config{URL: *rawURL, AuthHeader: *header, AuthPrefix: *prefix, AllowInsecureHTTP: *insecure}
	if err := cfg.Validate(); err != nil {
		return err
	}

	d, err := openAdminDB(*db)
	if err != nil {
		return err
	}
	defer d.Close()
	if err := d.UpstreamStore().Put(principal.TenantID(*tenant), *toolName, persistence.UpstreamConfig{
		URL: *rawURL, AuthHeader: *header, AuthPrefix: *prefix, AllowInsecureHTTP: *insecure,
	}); err != nil {
		return err
	}
	fmt.Fprintf(out, "upstream for %s in %s: POST %s (credential in %s)\n", *toolName, *tenant, *rawURL, cfg.AuthHeader)
	if !d.SecretStore().Enrolled(principal.TenantID(*tenant), *toolName) {
		fmt.Fprintln(out, "Note: no secret is enrolled for this tool yet; /v1/execute will refuse it until one is.")
	}
	return nil
}
