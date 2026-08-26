package main

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"io"
	"os"
)

// cmdKeygen generates an Ed25519 keypair for signing evidence anchors.
//
// The private key goes somewhere only the control plane (or an offline
// operator) can reach; the public key is distributed to anyone who verifies
// evidence. The two files are written 0600, and the private key is never
// printed to stdout, so it does not land in a terminal scrollback or a CI log.
func cmdKeygen(args []string, out io.Writer) error {
	fs := newFlagSet("keygen", out)
	privPath := fs.String("priv", "anchor-key.priv", "path to write the private key (hex)")
	pubPath := fs.String("pub", "anchor-key.pub", "path to write the public key (hex)")
	force := fs.Bool("force", false, "overwrite existing key files")
	if err := fs.Parse(args); err != nil {
		return err
	}

	// Refuse to clobber an existing private key: overwriting it would silently
	// invalidate every anchor already signed with it.
	if !*force {
		for _, p := range []string{*privPath, *pubPath} {
			if _, err := os.Stat(p); err == nil {
				return fmt.Errorf("%s already exists; use -force to overwrite", p)
			}
		}
	}

	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return fmt.Errorf("cannot generate key: %w", err)
	}

	if err := os.WriteFile(*privPath, []byte(hex.EncodeToString(priv)+"\n"), 0o600); err != nil {
		return fmt.Errorf("cannot write private key: %w", err)
	}
	if err := os.WriteFile(*pubPath, []byte(hex.EncodeToString(pub)+"\n"), 0o600); err != nil {
		return fmt.Errorf("cannot write public key: %w", err)
	}

	fmt.Fprintf(out, "wrote private key to %s (keep this on the control plane only)\n", *privPath)
	fmt.Fprintf(out, "wrote public key  to %s (distribute to verifiers)\n", *pubPath)
	return nil
}
