package main

import (
	"context"
	"fmt"
	"io"
	"os"
	"time"

	"github.com/chrisokeke147/runtimex/internal/adapters/s3anchor"
	"github.com/chrisokeke147/runtimex/internal/enforcement/evidence"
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
	keyPath := fs.String("anchor-key", "", "optional Ed25519 private key (hex) to sign anchors")
	keyID := fs.String("key-id", "", "identifier for the signing key (required with -anchor-key)")
	s3Bucket := fs.String("s3-bucket", "", "also publish to this S3 bucket under Object Lock (WORM)")
	s3Region := fs.String("s3-region", os.Getenv("AWS_REGION"), "bucket region (default $AWS_REGION)")
	s3Prefix := fs.String("s3-prefix", "", `object key prefix, e.g. "runtimex/prod/"`)
	s3Retain := fs.Int("s3-retain-days", 0, "Object Lock retention in days (required with -s3-bucket)")
	s3Mode := fs.String("s3-mode", s3anchor.ModeCompliance, "Object Lock mode: COMPLIANCE or GOVERNANCE")
	s3Endpoint := fs.String("s3-endpoint", "", "S3-compatible endpoint (e.g. MinIO); path-style requests")
	s3Insecure := fs.Bool("s3-allow-insecure-http", false, "permit an http:// loopback endpoint, for development only")
	if err := fs.Parse(args); err != nil {
		return err
	}

	// Build the WORM sink before touching anything, so a misconfiguration fails
	// fast instead of after the local file has been written.
	var worm *s3anchor.Anchorer
	if *s3Bucket != "" {
		var err error
		worm, err = s3anchor.New(s3anchor.Config{
			Bucket: *s3Bucket, Region: *s3Region, Prefix: *s3Prefix,
			RetainDays: *s3Retain, Mode: *s3Mode,
			Endpoint: *s3Endpoint, AllowInsecureHTTP: *s3Insecure,
			// Standard AWS environment variables, never flags: a credential on
			// the command line lands in shell history and the process list.
			Credentials: s3anchor.Credentials{
				AccessKeyID:     os.Getenv("AWS_ACCESS_KEY_ID"),
				SecretAccessKey: os.Getenv("AWS_SECRET_ACCESS_KEY"),
				SessionToken:    os.Getenv("AWS_SESSION_TOKEN"),
			},
		})
		if err != nil {
			return err
		}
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

	signed := false
	if *keyPath != "" {
		if *keyID == "" {
			return fmt.Errorf("-key-id is required when signing with -anchor-key")
		}
		priv, err := loadAnchorPrivateKey(*keyPath)
		if err != nil {
			return err
		}
		if err := evidence.SignAnchors(anchors, priv, *keyID); err != nil {
			return err
		}
		signed = true
	}

	// WORM first: if the operator asked for a locked copy, failing to make one
	// is an error, never a silent fallback to a local-only anchor.
	if worm != nil {
		key, err := worm.PublishKey(context.Background(), anchors)
		if err != nil {
			return err
		}
		fmt.Fprintf(out, "locked %d anchor(s) in s3://%s/%s (%s, %d days)\n",
			len(anchors), *s3Bucket, key, *s3Mode, *s3Retain)
	}

	if err := evidence.NewFileAnchorer(*anchorsPath).Publish(context.Background(), anchors); err != nil {
		return err
	}

	for _, a := range anchors {
		fmt.Fprintf(out, "anchored tenant %-16s seq %-6d head %s root %s\n",
			a.Tenant, a.Sequence, a.Head[:16], a.MerkleRoot[:16])
	}
	if signed {
		fmt.Fprintf(out, "published %d signed anchor(s) (key %s) to %s\n", len(anchors), *keyID, *anchorsPath)
	} else {
		fmt.Fprintf(out, "published %d anchor(s) to %s\n", len(anchors), *anchorsPath)
	}
	return nil
}
