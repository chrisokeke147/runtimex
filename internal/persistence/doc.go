// Package persistence provides durable backends for the RuntimeX control-plane
// state that must survive a restart: the tool registry, the identity directory,
// credential enrollments, and recorded approvals.
//
// # Why this exists
//
// Without it, every registry entry, API key, secret enrollment, and approval is
// lost when the process stops. That caps the system at "demo": an operator
// cannot restart RuntimeX without re-seeding it, and an approval granted a
// moment before a crash is forgotten.
//
// # Backend, not authority
//
// This package stores bytes. It holds none of the security logic — digest
// pinning, constant-time key comparison, the resolution gates, approval keying —
// all of which stay in the enforcement packages and are exercised identically
// whether the backend is in-memory or durable. That is the whole point of the
// Backend interfaces: swapping storage must not change a single enforcement
// decision.
//
// # SQLite now, Postgres later
//
// The P1 backend is SQLite via modernc.org/sqlite — pure Go, no cgo, a single
// file, zero operational surface. It is the right fit for the locked
// self-hosted-single-node deployment: durability without standing up a database
// server. The SQL is deliberately portable, and every query is tenant-scoped,
// so a Postgres backend for the multi-tenant SaaS plane is a second
// implementation of the same interfaces rather than a rewrite. Postgres is where
// row-level security and cross-node concurrency will live; SQLite is not asked
// to provide them.
//
// # Tenant scoping is a security property
//
// Every read and write is scoped by tenant, and the isolation is tested against
// the real database rather than only through the enforcement layer — a storage
// backend that ignored the tenant column would be a cross-tenant defect no
// amount of correct policy could catch.
package persistence
