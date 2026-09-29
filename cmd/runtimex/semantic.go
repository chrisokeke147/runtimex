package main

import (
	"fmt"
	"io"
	"log/slog"
	"os"
	"strconv"

	"github.com/runtimex/runtimex/internal/adapters/semanticdetect"
	"github.com/runtimex/runtimex/internal/enforcement/semantic"
	"github.com/runtimex/runtimex/internal/enforcement/taint"
)

// buildSemantic starts the asynchronous semantic screener when a classifier is
// configured, and returns nil otherwise (deterministic detection still runs).
//
// Configuration comes from the environment, so a classifier token never lands
// in shell history:
//
//	RUNTIMEX_SEMANTIC_URL        https endpoint speaking the semanticdetect contract
//	RUNTIMEX_SEMANTIC_TOKEN      optional credential for it
//	RUNTIMEX_SEMANTIC_HEADER     header carrying the token (default Authorization, Bearer)
//	RUNTIMEX_SEMANTIC_THRESHOLD  minimum score that taints a session (default 0.8)
//
// Enabling it sends content your agents read to that endpoint.
func buildSemantic(store *taint.Store, logger *slog.Logger, out io.Writer) (*semantic.Screener, error) {
	url := os.Getenv("RUNTIMEX_SEMANTIC_URL")
	if url == "" {
		return nil, nil
	}
	clf, err := semanticdetect.New(semanticdetect.Config{
		URL:        url,
		Token:      os.Getenv("RUNTIMEX_SEMANTIC_TOKEN"),
		AuthHeader: os.Getenv("RUNTIMEX_SEMANTIC_HEADER"),
	}, nil)
	if err != nil {
		return nil, err
	}
	threshold := 0.8
	if v := os.Getenv("RUNTIMEX_SEMANTIC_THRESHOLD"); v != "" {
		f, err := strconv.ParseFloat(v, 64)
		if err != nil || f <= 0 || f > 1 {
			return nil, fmt.Errorf("RUNTIMEX_SEMANTIC_THRESHOLD must be a number in (0, 1]")
		}
		threshold = f
	}
	s, err := semantic.New(clf, store, semantic.Options{Threshold: threshold, Logger: logger})
	if err != nil {
		return nil, err
	}
	fmt.Fprintf(out, "semantic injection screening enabled (async, threshold %.2f); content sent to %s\n", threshold, url)
	return s, nil
}
