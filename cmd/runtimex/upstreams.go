package main

import (
	"log/slog"
	"sync"

	"github.com/chrisokeke147/runtimex/internal/adapters/httpupstream"
	"github.com/chrisokeke147/runtimex/internal/core/principal"
	"github.com/chrisokeke147/runtimex/internal/enforcement/credentials"
	"github.com/chrisokeke147/runtimex/internal/persistence"
)

// dbUpstreams resolves a tenant's tool to an HTTP upstream from the endpoint
// configuration `runtimex admin upstream set` stored.
//
// Upstreams are cached per (tenant, tool) and rebuilt only when the stored
// configuration changes, so connections are reused rather than a new client
// (and its idle connections) being created on every call. A configuration that
// no longer validates resolves to nothing, which /v1/execute reports as
// "no_upstream" rather than calling anything.
type dbUpstreams struct {
	store *persistence.UpstreamStore
	log   *slog.Logger

	mu    sync.Mutex
	cache map[string]cachedUpstream
}

type cachedUpstream struct {
	cfg persistence.UpstreamConfig
	up  *httpupstream.Upstream
}

func newDBUpstreams(db *persistence.DB, log *slog.Logger) *dbUpstreams {
	return &dbUpstreams{store: db.UpstreamStore(), log: log, cache: map[string]cachedUpstream{}}
}

func (d *dbUpstreams) Upstream(tenant principal.TenantID, toolName string) (credentials.Upstream, bool) {
	cfg, ok, err := d.store.Get(tenant, toolName)
	if err != nil {
		d.log.Error("upstream lookup failed", "tenant", string(tenant), "tool", toolName, "error", err)
		return nil, false
	}
	if !ok {
		return nil, false
	}

	key := string(tenant) + "\x00" + toolName
	d.mu.Lock()
	defer d.mu.Unlock()
	if c, hit := d.cache[key]; hit && c.cfg == cfg {
		return c.up, true
	}
	up, err := httpupstream.New(httpupstream.Config{
		URL:               cfg.URL,
		AuthHeader:        cfg.AuthHeader,
		AuthPrefix:        cfg.AuthPrefix,
		AllowInsecureHTTP: cfg.AllowInsecureHTTP,
	})
	if err != nil {
		d.log.Error("stored upstream is invalid", "tenant", string(tenant), "tool", toolName, "error", err)
		delete(d.cache, key)
		return nil, false
	}
	d.cache[key] = cachedUpstream{cfg: cfg, up: up}
	return up, true
}
