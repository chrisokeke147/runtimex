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
	"os/user"
	"path/filepath"
	"strings"

	"github.com/chrisokeke147/runtimex/internal/adapters/httpupstream"
	"github.com/chrisokeke147/runtimex/internal/adapters/whatsapp"
	"github.com/chrisokeke147/runtimex/internal/core/principal"
	"github.com/chrisokeke147/runtimex/internal/core/tool"
	"github.com/chrisokeke147/runtimex/internal/enforcement/identity"
	"github.com/chrisokeke147/runtimex/internal/enforcement/tools"
	"github.com/chrisokeke147/runtimex/internal/persistence"
)

// cmdAdmin provisions and manages durable state: API keys, subjects, tools,
// grants, enrolled secrets and execution endpoints. It is the production
// counterpart of `serve -seed`, which only ever creates the fixed development
// scenario.
//
// It writes the SQLite database `serve -db` reads, through the same Directory
// and Registry the gateway uses, so every validation the engine applies also
// applies here. Because the gateway reads that database on every request, a
// revocation takes effect on a running server immediately — no restart.
//
// Every change is appended to a hash-chained admin audit log (`admin audit`).
// Secrets never arrive as flags (they would land in shell history and the
// process list): a downstream secret is read from piped stdin, and an API key is
// generated here and shown exactly once. Listings never show key material, a
// secret, or a full contact number.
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
	case "audit":
		return adminAudit(rest, out)
	case "show":
		return adminShow(rest, out)
	case "help", "-h", "--help":
		_, _ = io.WriteString(out, adminUsage)
		return nil
	default:
		_, _ = io.WriteString(out, adminUsage)
		return fmt.Errorf("admin: unknown subcommand %q", sub)
	}
}

const adminUsage = `Provision and manage RuntimeX durable state (the database "serve -db" reads).
Changes take effect on a running server immediately and are recorded in the
admin audit log.

Keys
  runtimex admin key create    -db FILE -tenant T -agent-name N -agent-version V [-agent-id ID] [-class data_plane|control_plane]
  runtimex admin key list      -db FILE [-tenant T]
  runtimex admin key revoke    -db FILE -digest PREFIX
  runtimex admin key rotate    -db FILE -digest PREFIX         (mints a replacement, then revokes the old key)
Subjects
  runtimex admin subject set   -db FILE -tenant T -id ID -type TYPE [-role ROLE] [-contact +E164]
  runtimex admin subject list  -db FILE [-tenant T]
  runtimex admin subject remove -db FILE -tenant T -id ID
Tools and capabilities
  runtimex admin tool register -db FILE -tenant T -manifest tool.json
  runtimex admin tool list     -db FILE [-tenant T]
  runtimex admin tool status   -db FILE -tenant T -tool NAME -status active|disabled|quarantined
  runtimex admin grant         -db FILE -tenant T -agent-name N -tool NAME -ops op1,op2
  runtimex admin grant revoke  -db FILE -tenant T -agent-name N -tool NAME -ops op1,op2
Execution
  runtimex admin secret enroll -db FILE -tenant T -tool NAME      (secret on stdin)
  runtimex admin secret remove -db FILE -tenant T -tool NAME
  runtimex admin upstream set  -db FILE -tenant T -tool NAME -url https://... [-auth-header H] [-auth-prefix P]
  runtimex admin upstream remove -db FILE -tenant T -tool NAME
Overview and audit
  runtimex admin show          -db FILE [-tenant T]
  runtimex admin audit         -db FILE [-tenant T] [-verify]

Examples:
  runtimex admin key create -db rtx.db -tenant ten_acme -agent-name payments-agent -agent-version 1.0.0
  printf '%s' "$WALLET_API_SECRET" | runtimex admin secret enroll -db rtx.db -tenant ten_acme -tool wallet
`

// ---- shared plumbing -------------------------------------------------------------

// openAdminDB opens the database named by -db.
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

// verb splits "noun verb -flags" into the verb and its flag arguments, checking
// the verb is one this noun supports.
func verb(noun string, args []string, allowed ...string) (string, []string, error) {
	if len(args) > 0 {
		for _, a := range allowed {
			if args[0] == a {
				return a, args[1:], nil
			}
		}
	}
	return "", nil, fmt.Errorf("admin %s: expected one of %s", noun, strings.Join(allowed, ", "))
}

// adminActor names who made a change, for the audit log. It is the local OS
// account: whoever can run this command can already write the database, so it
// records accountability, not authentication.
func adminActor() string {
	if u, err := user.Current(); err == nil && u.Username != "" {
		return u.Username
	}
	return "unknown"
}

// audit records a change that has already been applied. If recording fails the
// change stands but the operator is told loudly, because an unrecorded change is
// exactly what the audit log exists to prevent.
func audit(d *persistence.DB, action, tenant, target string) error {
	if err := d.AppendAudit(adminActor(), action, tenant, target); err != nil {
		return fmt.Errorf("admin: change applied but NOT recorded in the audit log: %w", err)
	}
	return nil
}

// ---- keys ------------------------------------------------------------------------

func adminKey(args []string, out io.Writer) error {
	v, rest, err := verb("key", args, "create", "list", "revoke", "rotate")
	if err != nil {
		return err
	}
	switch v {
	case "create":
		return adminKeyCreate(rest, out)
	case "list":
		return adminKeyList(rest, out)
	default:
		return adminKeyRevoke(v, rest, out)
	}
}

func adminKeyCreate(args []string, out io.Writer) error {
	fs := newFlagSet("admin key create", out)
	db := fs.String("db", "", "database file")
	tenant := fs.String("tenant", "", "tenant the key belongs to")
	agentName := fs.String("agent-name", "", "agent name policies match on")
	agentVersion := fs.String("agent-version", "", "agent version")
	agentID := fs.String("agent-id", "", "agent id (default agt_<agent-name>)")
	class := fs.String("class", string(identity.KeyClassDataPlane), "data_plane (agent traffic) or control_plane (operators)")
	if err := fs.Parse(args); err != nil {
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

	d, err := openAdminDB(*db)
	if err != nil {
		return err
	}
	defer d.Close()
	raw, err := mintKey(d, identity.Key{
		Class: kc, Tenant: principal.TenantID(*tenant), AgentID: principal.AgentID(id),
		AgentName: *agentName, AgentVersion: *agentVersion,
	})
	if err != nil {
		return err
	}
	printNewKey(out, kc, *tenant, *agentName, *agentVersion, raw)
	return audit(d, "key.create", *tenant, keyTarget(raw, *agentName, *agentVersion, kc))
}

// mintKey generates and stores a key with the given identity, returning the
// raw key material. It is the only place key material exists in the clear.
func mintKey(d *persistence.DB, k identity.Key) (string, error) {
	raw, err := newAPIKey(k.Class)
	if err != nil {
		return "", err
	}
	if err := identity.NewDirectoryWithBackend(d.IdentityBackend()).AddKey(raw, k); err != nil {
		return "", err
	}
	return raw, nil
}

func printNewKey(out io.Writer, kc identity.KeyClass, tenant, agent, version, raw string) {
	fmt.Fprintf(out, "created %s key for tenant %s, agent %s@%s\n\n  %s\n\n", kc, tenant, agent, version, raw)
	fmt.Fprintln(out, "Store it now in your secret manager. Only its SHA-256 digest is kept;")
	fmt.Fprintln(out, "it cannot be shown again. Lost keys are replaced, not recovered.")
}

// keyTarget identifies a key in the audit log by digest prefix only.
func keyTarget(raw, agent, version string, kc identity.KeyClass) string {
	return fmt.Sprintf("digest=%s agent=%s@%s class=%s",
		identity.HashKey(raw)[:persistence.DigestPrefixLen], agent, version, kc)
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

func adminKeyList(args []string, out io.Writer) error {
	fs := newFlagSet("admin key list", out)
	db := fs.String("db", "", "database file")
	tenant := fs.String("tenant", "", "only this tenant")
	if err := fs.Parse(args); err != nil {
		return err
	}
	d, err := openAdminDB(*db)
	if err != nil {
		return err
	}
	defer d.Close()
	keys, err := d.ListKeys(*tenant)
	if err != nil {
		return err
	}
	if len(keys) == 0 {
		fmt.Fprintln(out, "no keys")
		return nil
	}
	fmt.Fprintf(out, "%-14s %-14s %-16s %s\n", "DIGEST", "CLASS", "TENANT", "AGENT")
	for _, k := range keys {
		fmt.Fprintf(out, "%-14s %-14s %-16s %s@%s\n", k.DigestPrefix, k.Class, k.Tenant, k.AgentName, k.AgentVersion)
	}
	return nil
}

// adminKeyRevoke handles both revoke and rotate. Rotation mints the replacement
// first and revokes only once it exists, so a failure midway never leaves the
// agent with no working key.
func adminKeyRevoke(v string, args []string, out io.Writer) error {
	fs := newFlagSet("admin key "+v, out)
	db := fs.String("db", "", "database file")
	digest := fs.String("digest", "", "key digest prefix, as shown by `admin key list` (at least 8 characters)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if err := requireFlags("digest", *digest); err != nil {
		return err
	}
	d, err := openAdminDB(*db)
	if err != nil {
		return err
	}
	defer d.Close()
	old, err := d.FindKey(*digest)
	if err != nil {
		return fmt.Errorf("admin: %w", err)
	}
	oldTarget := fmt.Sprintf("digest=%s agent=%s@%s class=%s",
		old.Digest[:persistence.DigestPrefixLen], old.AgentName, old.AgentVersion, old.Class)

	if v == "rotate" {
		raw, err := mintKey(d, identity.Key{
			Class: old.Class, Tenant: old.Tenant, AgentID: old.AgentID,
			AgentName: old.AgentName, AgentVersion: old.AgentVersion,
		})
		if err != nil {
			return fmt.Errorf("admin: could not mint the replacement; the old key is untouched: %w", err)
		}
		printNewKey(out, old.Class, string(old.Tenant), old.AgentName, old.AgentVersion, raw)
		if err := audit(d, "key.create", string(old.Tenant), keyTarget(raw, old.AgentName, old.AgentVersion, old.Class)+" rotates="+old.Digest[:persistence.DigestPrefixLen]); err != nil {
			return err
		}
	}

	if err := d.RevokeKey(old.Digest); err != nil {
		return fmt.Errorf("admin: %w", err)
	}
	fmt.Fprintf(out, "revoked key %s (%s@%s in %s); requests presenting it are now rejected\n",
		old.Digest[:persistence.DigestPrefixLen], old.AgentName, old.AgentVersion, old.Tenant)
	return audit(d, "key.revoke", string(old.Tenant), oldTarget)
}

// ---- subjects --------------------------------------------------------------------

func adminSubject(args []string, out io.Writer) error {
	v, rest, err := verb("subject", args, "set", "list", "remove")
	if err != nil {
		return err
	}
	switch v {
	case "set":
		return adminSubjectSet(rest, out)
	case "list":
		return adminSubjectList(rest, out)
	default:
		return adminSubjectRemove(rest, out)
	}
}

func adminSubjectSet(args []string, out io.Writer) error {
	fs := newFlagSet("admin subject set", out)
	db := fs.String("db", "", "database file")
	tenant := fs.String("tenant", "", "tenant")
	id := fs.String("id", "", "subject id your application passes as subject_id")
	typ := fs.String("type", "", `subject type, e.g. "user"`)
	role := fs.String("role", "", "role policies match on (the only role RuntimeX will vouch for)")
	contact := fs.String("contact", "", "E.164 number approval codes are sent to, e.g. +2348012345678")
	if err := fs.Parse(args); err != nil {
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
		contactNote = "contact " + persistence.MaskContact(c)
	}
	fmt.Fprintf(out, "subject %s in %s: type=%s role=%q, %s\n", *id, *tenant, *typ, *role, contactNote)
	return audit(d, "subject.set", *tenant, fmt.Sprintf("id=%s role=%s %s", *id, *role, contactNote))
}

func adminSubjectList(args []string, out io.Writer) error {
	fs := newFlagSet("admin subject list", out)
	db := fs.String("db", "", "database file")
	tenant := fs.String("tenant", "", "only this tenant")
	if err := fs.Parse(args); err != nil {
		return err
	}
	d, err := openAdminDB(*db)
	if err != nil {
		return err
	}
	defer d.Close()
	subs, err := d.ListSubjects(*tenant)
	if err != nil {
		return err
	}
	if len(subs) == 0 {
		fmt.Fprintln(out, "no subjects")
		return nil
	}
	fmt.Fprintf(out, "%-16s %-20s %-10s %-14s %s\n", "TENANT", "ID", "TYPE", "ROLE", "CONTACT")
	for _, s := range subs {
		c := s.ContactMasked
		if c == "" {
			c = "-"
		}
		fmt.Fprintf(out, "%-16s %-20s %-10s %-14s %s\n", s.Tenant, s.ID, s.Type, s.Role, c)
	}
	return nil
}

func adminSubjectRemove(args []string, out io.Writer) error {
	fs := newFlagSet("admin subject remove", out)
	db := fs.String("db", "", "database file")
	tenant := fs.String("tenant", "", "tenant")
	id := fs.String("id", "", "subject id")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if err := requireFlags("tenant", *tenant, "id", *id); err != nil {
		return err
	}
	d, err := openAdminDB(*db)
	if err != nil {
		return err
	}
	defer d.Close()
	if err := d.DeleteSubject(principal.TenantID(*tenant), *id); err != nil {
		return fmt.Errorf("admin: subject %s in %s: %w", *id, *tenant, err)
	}
	fmt.Fprintf(out, "removed subject %s from %s; requests naming it now resolve as unverified\n", *id, *tenant)
	return audit(d, "subject.remove", *tenant, "id="+*id)
}

// ---- tools -----------------------------------------------------------------------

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
	v, rest, err := verb("tool", args, "register", "list", "status")
	if err != nil {
		return err
	}
	switch v {
	case "register":
		return adminToolRegister(rest, out)
	case "list":
		return adminShowTools(rest, out, "admin tool list")
	default:
		return adminToolStatus(rest, out)
	}
}

func adminToolRegister(args []string, out io.Writer) error {
	fs := newFlagSet("admin tool register", out)
	db := fs.String("db", "", "database file")
	tenant := fs.String("tenant", "", "tenant")
	manifest := fs.String("manifest", "", "path to the tool manifest (JSON)")
	if err := fs.Parse(args); err != nil {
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
	digest := t.Manifest.ComputeDigest()[:16]
	fmt.Fprintf(out, "registered tool %s in %s: %d operation(s), manifest digest %s\n",
		t.Name, *tenant, len(t.Operations), digest)
	fmt.Fprintln(out, "The digest is pinned: any later change to this manifest must be re-registered here.")
	return audit(d, "tool.register", *tenant, fmt.Sprintf("tool=%s ops=%d digest=%s", t.Name, len(t.Operations), digest))
}

func adminToolStatus(args []string, out io.Writer) error {
	fs := newFlagSet("admin tool status", out)
	db := fs.String("db", "", "database file")
	tenant := fs.String("tenant", "", "tenant")
	toolName := fs.String("tool", "", "tool name")
	status := fs.String("status", "", "active, disabled or quarantined")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if err := requireFlags("tenant", *tenant, "tool", *toolName, "status", *status); err != nil {
		return err
	}
	d, err := openAdminDB(*db)
	if err != nil {
		return err
	}
	defer d.Close()
	reg := tools.NewRegistryWithBackend(d.ToolBackend())
	if _, ok := reg.Tool(principal.TenantID(*tenant), *toolName); !ok {
		return fmt.Errorf("admin: no tool %s in %s", *toolName, *tenant)
	}
	if err := reg.SetStatus(principal.TenantID(*tenant), *toolName, tool.Status(*status)); err != nil {
		return err
	}
	fmt.Fprintf(out, "tool %s in %s is now %s\n", *toolName, *tenant, *status)
	return audit(d, "tool.status", *tenant, fmt.Sprintf("tool=%s status=%s", *toolName, *status))
}

// ---- grants ----------------------------------------------------------------------

func adminGrant(args []string, out io.Writer) error {
	// `admin grant -flags` (no verb) grants, for compatibility with the
	// original form; `admin grant add|revoke -flags` are explicit.
	revoke := false
	if len(args) > 0 && !strings.HasPrefix(args[0], "-") {
		v, rest, err := verb("grant", args, "add", "revoke")
		if err != nil {
			return err
		}
		revoke, args = v == "revoke", rest
	}
	name := "admin grant"
	if revoke {
		name = "admin grant revoke"
	}
	fs := newFlagSet(name, out)
	db := fs.String("db", "", "database file")
	tenant := fs.String("tenant", "", "tenant")
	agentName := fs.String("agent-name", "", "agent holding the capability")
	toolName := fs.String("tool", "", "tool name")
	ops := fs.String("ops", "", "comma-separated operations")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if err := requireFlags("tenant", *tenant, "agent-name", *agentName, "tool", *toolName, "ops", *ops); err != nil {
		return err
	}
	var list []string
	for _, op := range strings.Split(*ops, ",") {
		if op = strings.TrimSpace(op); op != "" {
			list = append(list, op)
		}
	}
	if len(list) == 0 {
		return errors.New("admin: -ops named no operations")
	}

	d, err := openAdminDB(*db)
	if err != nil {
		return err
	}
	defer d.Close()
	reg := tools.NewRegistryWithBackend(d.ToolBackend())
	for _, op := range list {
		g := tools.Grant{Tenant: principal.TenantID(*tenant), AgentName: *agentName, ToolName: *toolName, Operation: op}
		if revoke {
			err = reg.Revoke(g)
		} else {
			err = reg.Grant(g)
		}
		if err != nil {
			return err
		}
	}
	target := fmt.Sprintf("agent=%s tool=%s ops=%s", *agentName, *toolName, strings.Join(list, ","))
	if revoke {
		fmt.Fprintf(out, "revoked %s on %s from %s in %s\n", strings.Join(list, ","), *toolName, *agentName, *tenant)
		return audit(d, "grant.revoke", *tenant, target)
	}
	fmt.Fprintf(out, "granted %s on %s to %s in %s\n", strings.Join(list, ","), *toolName, *agentName, *tenant)
	fmt.Fprintln(out, "A grant is a capability, not a permission: policy still decides every call.")
	return audit(d, "grant.add", *tenant, target)
}

// ---- secrets ---------------------------------------------------------------------

func adminSecret(args []string, in io.Reader, out io.Writer) error {
	v, rest, err := verb("secret", args, "enroll", "remove")
	if err != nil {
		return err
	}
	fs := newFlagSet("admin secret "+v, out)
	db := fs.String("db", "", "database file")
	tenant := fs.String("tenant", "", "tenant")
	toolName := fs.String("tool", "", "tool whose downstream secret this is")
	if err := fs.Parse(rest); err != nil {
		return err
	}
	if err := requireFlags("tenant", *tenant, "tool", *toolName); err != nil {
		return err
	}

	if v == "remove" {
		d, err := openAdminDB(*db)
		if err != nil {
			return err
		}
		defer d.Close()
		if err := d.UnenrollSecret(principal.TenantID(*tenant), *toolName); err != nil {
			return fmt.Errorf("admin: secret for %s in %s: %w", *toolName, *tenant, err)
		}
		fmt.Fprintf(out, "removed the downstream secret for %s in %s; /v1/execute now refuses it\n", *toolName, *tenant)
		return audit(d, "secret.remove", *tenant, "tool="+*toolName)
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
	return audit(d, "secret.enroll", *tenant, "tool="+*toolName)
}

// ---- upstreams -------------------------------------------------------------------

func adminUpstream(args []string, out io.Writer) error {
	v, rest, err := verb("upstream", args, "set", "remove")
	if err != nil {
		return err
	}
	fs := newFlagSet("admin upstream "+v, out)
	db := fs.String("db", "", "database file")
	tenant := fs.String("tenant", "", "tenant")
	toolName := fs.String("tool", "", "enrolled tool this endpoint executes")
	var rawURL, header, prefix *string
	var insecure *bool
	if v == "set" {
		rawURL = fs.String("url", "", "https endpoint; may contain {operation}")
		header = fs.String("auth-header", "", `header carrying the credential (default "Authorization")`)
		prefix = fs.String("auth-prefix", "", `credential prefix (default "Bearer " for Authorization, none otherwise)`)
		insecure = fs.Bool("allow-insecure-http", false, "permit http:// to a loopback host, for local development only")
	}
	if err := fs.Parse(rest); err != nil {
		return err
	}
	if err := requireFlags("tenant", *tenant, "tool", *toolName); err != nil {
		return err
	}

	if v == "remove" {
		d, err := openAdminDB(*db)
		if err != nil {
			return err
		}
		defer d.Close()
		if err := d.DeleteUpstream(principal.TenantID(*tenant), *toolName); err != nil {
			return fmt.Errorf("admin: upstream for %s in %s: %w", *toolName, *tenant, err)
		}
		fmt.Fprintf(out, "removed the upstream for %s in %s; /v1/execute now refuses it\n", *toolName, *tenant)
		return audit(d, "upstream.remove", *tenant, "tool="+*toolName)
	}

	if err := requireFlags("url", *rawURL); err != nil {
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
	return audit(d, "upstream.set", *tenant, fmt.Sprintf("tool=%s url=%s header=%s", *toolName, *rawURL, cfg.AuthHeader))
}

// ---- overview and audit ------------------------------------------------------------

func adminShow(args []string, out io.Writer) error {
	fs := newFlagSet("admin show", out)
	db := fs.String("db", "", "database file")
	tenant := fs.String("tenant", "", "only this tenant")
	if err := fs.Parse(args); err != nil {
		return err
	}
	pass := []string{"-db", *db, "-tenant", *tenant}
	fmt.Fprintln(out, "== keys")
	if err := adminKeyList(pass, out); err != nil {
		return err
	}
	fmt.Fprintln(out, "\n== subjects")
	if err := adminSubjectList(pass, out); err != nil {
		return err
	}
	fmt.Fprintln(out, "\n== tools")
	return adminShowTools(pass, out, "admin show")
}

func adminShowTools(args []string, out io.Writer, name string) error {
	fs := newFlagSet(name, out)
	db := fs.String("db", "", "database file")
	tenant := fs.String("tenant", "", "only this tenant")
	if err := fs.Parse(args); err != nil {
		return err
	}
	d, err := openAdminDB(*db)
	if err != nil {
		return err
	}
	defer d.Close()
	ts, err := d.ListTools(*tenant)
	if err != nil {
		return err
	}
	if len(ts) == 0 {
		fmt.Fprintln(out, "no tools")
		return nil
	}
	for _, t := range ts {
		mode := "advisory (no secret enrolled)"
		switch {
		case t.Enrolled && t.UpstreamURL != "":
			mode = "ENFORCED -> " + t.UpstreamURL
		case t.Enrolled:
			mode = "secret enrolled, no upstream (execute refuses)"
		}
		fmt.Fprintf(out, "%s/%s  status=%s  digest=%s\n  %s\n", t.Tenant, t.Name, t.Status, t.DigestPrefix, mode)
		if len(t.GrantedTo) == 0 {
			fmt.Fprintln(out, "  grants: none")
		} else {
			fmt.Fprintf(out, "  grants: %s\n", strings.Join(t.GrantedTo, ", "))
		}
	}
	return nil
}

func adminAudit(args []string, out io.Writer) error {
	fs := newFlagSet("admin audit", out)
	db := fs.String("db", "", "database file")
	tenant := fs.String("tenant", "", "only this tenant")
	verify := fs.Bool("verify", false, "verify the audit chain instead of listing it")
	if err := fs.Parse(args); err != nil {
		return err
	}
	d, err := openAdminDB(*db)
	if err != nil {
		return err
	}
	defer d.Close()
	if *verify {
		n, err := d.VerifyAudit()
		if err != nil {
			fmt.Fprintf(out, "AUDIT VERIFICATION FAILED after %d intact entr(ies): %v\n", n, err)
			return errors.New("admin audit chain is not intact")
		}
		fmt.Fprintf(out, "OK: %d audit entr(ies); every hash and link verified\n", n)
		return nil
	}
	entries, err := d.ListAudit(*tenant)
	if err != nil {
		return err
	}
	if len(entries) == 0 {
		fmt.Fprintln(out, "no audit entries")
		return nil
	}
	for _, e := range entries {
		fmt.Fprintf(out, "#%-5d %s  %-10s %-16s %-16s %s\n",
			e.Seq, e.At.Format("2006-01-02 15:04:05Z"), e.Actor, e.Action, e.Tenant, e.Target)
	}
	return nil
}
