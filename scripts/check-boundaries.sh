#!/usr/bin/env bash
#
# Architectural boundary gates.
#
# These are security controls, not style checks. Each one enforces an invariant
# that the RuntimeX architecture depends on and that ordinary code review
# reliably fails to catch as a codebase grows.
set -uo pipefail

fail=0

note() { printf '  %s\n' "$*"; }
gate() { printf '\n[gate] %s\n' "$*"; }

# ---------------------------------------------------------------------------
# Gate A: internal/core must not depend on any outer layer.
#
# core is the pure domain: ActionContract, Decision, Principal, Tool. If it can
# reach enforcement, management, adapters, or platform, then domain rules start
# depending on transport and storage, and the kernel stops being testable in
# isolation. This is the check that keeps the modular monolith modular.
# ---------------------------------------------------------------------------
gate "A: internal/core imports no outer layer"
core_violations=$(
  go list -f '{{$p := .ImportPath}}{{range .Imports}}{{$p}} -> {{.}}
{{end}}{{range .TestImports}}{{$p}} -> {{.}}
{{end}}' ./internal/core/... 2>/dev/null |
  grep -E 'runtimex/internal/(enforcement|management|adapters|platform)' || true
)
if [ -n "$core_violations" ]; then
  note "FAIL: internal/core imports an outer layer:"
  printf '%s\n' "$core_violations" | sed 's/^/    /'
  fail=1
else
  note "ok"
fi

# ---------------------------------------------------------------------------
# Gate B: no customer-specific domain logic in the engine.
#
# TRY is customer zero, not the product. If rider/driver/keke/NGN vocabulary
# reaches internal/core or internal/enforcement, RuntimeX has quietly become a
# bespoke tool for one company and customer #2 becomes a rewrite instead of a
# config change. TRY vocabulary belongs in policies/packs/try-wallet/ and in the
# tool registry.
#
# Test files are exempt: fixtures naturally use the customer-zero scenario, and
# banning that would make the tests less concrete for no security benefit.
# ---------------------------------------------------------------------------
gate "B: no TRY-specific vocabulary in core or enforcement"
try_terms='\b(rider|keke|hailing|novapath)\b|\bNGN\b|\bBVN\b|\bNIN\b'
try_violations=$(
  find internal/core internal/enforcement -name '*.go' ! -name '*_test.go' 2>/dev/null |
  xargs --no-run-if-empty grep -nEi "$try_terms" || true
)
if [ -n "$try_violations" ]; then
  note "FAIL: customer-specific vocabulary found in engine code:"
  printf '%s\n' "$try_violations" | sed 's/^/    /'
  note "Move this into policies/packs/try-wallet/ or the tool registry."
  fail=1
else
  note "ok"
fi

# ---------------------------------------------------------------------------
# Gate C: the engine must not log parameter values.
#
# Decisions reference parameters by hash. A stray print of a parameters map in
# the enforcement path would put customer content into logs and into the
# control plane, defeating the content-free default.
# ---------------------------------------------------------------------------
gate "C: no direct printing from the enforcement path"
print_violations=$(
  find internal/core internal/enforcement -name '*.go' ! -name '*_test.go' 2>/dev/null |
  xargs --no-run-if-empty grep -nE '\b(fmt\.Print|fmt\.Println|fmt\.Printf|println)\(' || true
)
if [ -n "$print_violations" ]; then
  note "FAIL: direct printing found; use the structured, redacting logger:"
  printf '%s\n' "$print_violations" | sed 's/^/    /'
  fail=1
else
  note "ok"
fi

printf '\n'
if [ "$fail" -ne 0 ]; then
  echo "boundary gates FAILED"
  exit 1
fi
echo "boundary gates passed"
