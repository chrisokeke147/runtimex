package principal

import "testing"

func verified() Principal {
	return Principal{
		Tenant:          "ten_try",
		Agent:           Agent{ID: "agt_1", Name: "try-wallet-agent", Version: "1.4.2"},
		Subject:         &Subject{ID: "usr_083", Type: "user", Role: "driver"},
		Session:         "ses_1",
		AssertionSource: AssertionSourceRuntimeXVerified,
	}
}

// Only RuntimeX-verified attributes may drive an authorization decision. If
// this ever becomes true for agent-claimed attributes, an agent under prompt
// injection can name its own role.
func TestOnlyRuntimeXVerifiedIsTrusted(t *testing.T) {
	cases := map[AssertionSource]bool{
		AssertionSourceRuntimeXVerified:   true,
		AssertionSourceAgentClaimed:       false,
		AssertionSourceUnverified:         false,
		AssertionSource("something-else"): false,
	}
	for src, want := range cases {
		if got := src.Trusted(); got != want {
			t.Errorf("%q.Trusted() = %v, want %v", src, got, want)
		}
	}
}

func TestAssertionSourceValid(t *testing.T) {
	valid := []AssertionSource{
		AssertionSourceUnverified, AssertionSourceAgentClaimed, AssertionSourceRuntimeXVerified,
	}
	for _, s := range valid {
		if !s.Valid() {
			t.Errorf("%q should be valid", s)
		}
	}
	for _, s := range []AssertionSource{"", "verified", "trusted"} {
		if s.Valid() {
			t.Errorf("%q should not be valid", s)
		}
	}
}

// TrustedSubjectRole is the accessor authorization code must use. An unverified
// role must not be reachable through it, however well-formed the principal is.
func TestTrustedSubjectRole(t *testing.T) {
	cases := []struct {
		name      string
		principal Principal
		wantRole  string
		wantOK    bool
	}{
		{
			name:      "verified with subject",
			principal: verified(),
			wantRole:  "driver",
			wantOK:    true,
		},
		{
			name: "agent-claimed role is not trusted",
			principal: func() Principal {
				p := verified()
				p.AssertionSource = AssertionSourceAgentClaimed
				return p
			}(),
			wantRole: "",
			wantOK:   false,
		},
		{
			name: "unverified role is not trusted",
			principal: func() Principal {
				p := verified()
				p.AssertionSource = AssertionSourceUnverified
				return p
			}(),
			wantRole: "",
			wantOK:   false,
		},
		{
			name: "verified but autonomous",
			principal: func() Principal {
				p := verified()
				p.Subject = nil
				return p
			}(),
			wantRole: "",
			wantOK:   false,
		},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			role, ok := c.principal.TrustedSubjectRole()
			if role != c.wantRole || ok != c.wantOK {
				t.Errorf("TrustedSubjectRole() = (%q, %v), want (%q, %v)",
					role, ok, c.wantRole, c.wantOK)
			}
		})
	}
}

// SubjectRole is the raw accessor and deliberately ignores trust; the test
// pins that difference so nobody "fixes" one into the other.
func TestSubjectRoleIgnoresTrust(t *testing.T) {
	p := verified()
	p.AssertionSource = AssertionSourceAgentClaimed
	if got := p.SubjectRole(); got != "driver" {
		t.Errorf("SubjectRole() = %q, want driver (raw accessor ignores trust)", got)
	}
	if _, ok := p.TrustedSubjectRole(); ok {
		t.Error("TrustedSubjectRole() returned ok for an agent-claimed principal")
	}
}

func TestOnBehalfOf(t *testing.T) {
	p := verified()
	if !p.OnBehalfOf() {
		t.Error("principal with a subject should report OnBehalfOf")
	}
	p.Subject = nil
	if p.OnBehalfOf() {
		t.Error("autonomous principal should not report OnBehalfOf")
	}
	if got := p.SubjectRole(); got != "" {
		t.Errorf("SubjectRole() on autonomous principal = %q, want empty", got)
	}
}

func TestValidate(t *testing.T) {
	cases := map[string]func(*Principal){
		"no tenant":            func(p *Principal) { p.Tenant = "" },
		"whitespace tenant":    func(p *Principal) { p.Tenant = "   " },
		"no agent id":          func(p *Principal) { p.Agent.ID = "" },
		"no agent version":     func(p *Principal) { p.Agent.Version = "" },
		"bad assertion":        func(p *Principal) { p.AssertionSource = "nonsense" },
		"subject without id":   func(p *Principal) { p.Subject.ID = "" },
		"subject without type": func(p *Principal) { p.Subject.Type = "" },
	}
	for name, mutate := range cases {
		t.Run(name, func(t *testing.T) {
			p := verified()
			s := *p.Subject
			p.Subject = &s
			mutate(&p)
			if err := p.Validate(); err == nil {
				t.Errorf("Validate accepted a principal with %s", name)
			}
		})
	}
}

// An unverified principal is a valid thing to construct and record. Refusing to
// authorize on it is policy's job, not this type's, so Validate must accept it.
func TestValidateAcceptsUnverifiedPrincipal(t *testing.T) {
	p := verified()
	p.AssertionSource = AssertionSourceUnverified
	if err := p.Validate(); err != nil {
		t.Errorf("Validate rejected an unverified but well-formed principal: %v", err)
	}
}

func TestValidateAcceptsAutonomousAgent(t *testing.T) {
	p := verified()
	p.Subject = nil
	if err := p.Validate(); err != nil {
		t.Errorf("Validate rejected an autonomous agent: %v", err)
	}
}

// String is used in logs, so it must not carry the subject's role, which is
// sensitive in some deployments.
func TestStringOmitsRole(t *testing.T) {
	got := verified().String()
	if want := "tenant=ten_try agent=agt_1@1.4.2 subject=usr_083"; got != want {
		t.Errorf("String() = %q, want %q", got, want)
	}
	p := verified()
	p.Subject = nil
	if got, want := p.String(), "tenant=ten_try agent=agt_1@1.4.2"; got != want {
		t.Errorf("String() for autonomous agent = %q, want %q", got, want)
	}
}
