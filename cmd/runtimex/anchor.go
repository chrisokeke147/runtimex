package main

import (
	"context"
	"fmt"
	"io"
	"time"

	"github.com/runtimex/runtimex/internal/enforcement/evidence"
)

// cmdAnchor publishes external anchors committing to the current evidence chain.
//
// Run it periodically (a cron, a timer) and point -anchors at storage the
// operator cannot quietly rewrite — S3 Object Lock, an external timestamping
// service, a counterparty. That external copy is what turns the tamper-evident
// chain into a tamper-detectable one: a later rewrite of the evidence log no
// longer matches the anchor held elsewhere.
//
// This is the producer side, so it uses the evidence library directly. The
// verifier (runtimex verify -anchors) recomputes independently.
func cmdAnchor(args []string, out io.Writer) error {
	fs := newFlagSet("anchor", out)
	evidencePath := fs.String("evidence", "runtimex-evidence.log", "path to the evidence chain log")
	anchorsPath := fs.String("anchors", "runtimex-anchors.log", "path to append anchors to")
	if err := fs.Parse(args); err != nil {
		return err
	}

	records, err := evidence.ReadFile(*evidencePath)
	if err != nil {
		return fmt.Errorf("cannot read evidence: %w", err)
	}
	if len(records) == 0 {
		fmt.Fprintln(out, "evidence chain is empty; nothing to anchor")
		return nil
	}

	anchors, err := evidence.ComputeAnchors(records, time.Now())
	if err != nil {
		return err
	}
	if err := evidence.NewFileAnchorer(*anchorsPath).Publish(context.Background(), anchors); err != nil {
		return err
	}

	for _, a := range anchors {
		fmt.Fprintf(out, "anchored tenant %-16s seq %-6d head %s root %s\n",
			a.Tenant, a.Sequence, a.Head[:16], a.MerkleRoot[:16])
	}
	fmt.Fprintf(out, "published %d anchor(s) to %s\n", len(anchors), *anchorsPath)
	return nil
}
