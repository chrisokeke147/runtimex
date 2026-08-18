// Package tool defines what an agent may act upon: tools, their operations,
// and the pinned manifest that fixes a tool's advertised interface.
//
// # Security boundary
//
// Two properties in this package drive enforcement decisions elsewhere and are
// therefore part of the security model rather than descriptive metadata:
//
//   - Sensitivity and Reversibility together determine whether an operation is
//     "consequential". Consequential operations fail closed when RuntimeX cannot
//     reach a decision; non-consequential ones may fail open with alerting.
//   - Manifest.Digest pins the exact interface a tool advertised at the moment
//     it was approved. Any later drift is treated as compromise, not as an
//     update, because a tool's description is attacker-reachable text that the
//     model will obey.
//
// # Threats addressed
//
//   - Tool poisoning (OWASP ASI04, CVE-2025-54136 class): manifest digests are
//     recomputed and compared before every invocation; drift quarantines the
//     tool rather than warning about it.
//   - Excessive agency / unsafe tool calls (ASI02): operations carry an explicit
//     sensitivity and reversibility, so "dangerous" is a declared property that
//     policy can test, not a judgement made at request time.
//   - Supply chain (ASI04): a tool is identified by its source and digest, not
//     by its self-reported name.
//
// This package is pure domain: no I/O, no third-party dependencies.
package tool
