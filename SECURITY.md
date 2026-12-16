# Security policy

RuntimeX is an authorization layer: a flaw in it can let an AI agent perform an
action it should not. Reports are taken seriously and handled privately.

## Reporting a vulnerability

**Do not open a public issue, pull request or discussion for a security
problem.**

Report it privately through GitHub: open the repository's **Security** tab and
choose **Report a vulnerability**. Only the maintainers can see the report.

Please include:

- what an attacker can do (for example: an action allowed that policy denies,
  an approval reused, evidence altered without detection, a credential
  exposed);
- the RuntimeX commit or version, and how it was configured;
- steps or a test that reproduces it.

You will get an acknowledgement, and we will keep you informed while the issue
is fixed. Please give us a reasonable chance to release a fix before any public
disclosure; we will credit you in the advisory unless you prefer otherwise.

## Supported versions

RuntimeX is pre-1.0. Security fixes are made on `main` only.

## In scope

Anything that breaks a guarantee RuntimeX states in [docs/security.md](docs/security.md),
including:

- an action reaching `ALLOW` that the loaded policy denies or gates;
- identity, tenant or session isolation failures;
- approval forgery, replay or transfer to a different payload;
- evidence-chain or anchor tampering that verification does not detect;
- credentials or secret values reaching agents, logs or evidence;
- bypasses of the MCP proxy's pinning, authorization or screening.

## Out of scope

- Prompt-injection text that the deterministic detector does not flag. The
  detector is documented as a signal, not a guarantee (see
  [docs/injection.md](docs/injection.md)); a bypass matters only if it leads to
  an action the authorization boundary should have stopped.
- Deployments that leave the agent holding the provider credential, which
  makes RuntimeX advisory by design (see [docs/security.md](docs/security.md)).
- Findings in the deliberately fake keys and adversarial corpus used by the
  tests.
