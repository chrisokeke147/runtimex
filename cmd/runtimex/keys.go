package main

import (
	"crypto/ed25519"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

// Anchor signing keys are Ed25519, stored as hex in a file: the private key as
// the 64-byte hex expansion (or a 32-byte seed), the public key as 32-byte hex.
// Hex-in-a-file is deliberately boring — it needs no key-management dependency,
// is trivial to inspect, and slots behind the same interface a KMS would later.
//
// The private key is a control-plane secret. It must never be deployed to a
// data-plane host: the whole value of a signed anchor is that the party who can
// rewrite the evidence log cannot also produce a valid signature.

// loadAnchorPrivateKey reads an Ed25519 private key from a hex file. A 32-byte
// value is treated as a seed and expanded; a 64-byte value is the full key.
func loadAnchorPrivateKey(path string) (ed25519.PrivateKey, error) {
	raw, err := readHexFile(path)
	if err != nil {
		return nil, err
	}
	switch len(raw) {
	case ed25519.SeedSize:
		return ed25519.NewKeyFromSeed(raw), nil
	case ed25519.PrivateKeySize:
		return ed25519.PrivateKey(raw), nil
	default:
		return nil, fmt.Errorf("anchor key %s: expected a %d-byte seed or %d-byte key, got %d bytes",
			path, ed25519.SeedSize, ed25519.PrivateKeySize, len(raw))
	}
}

// loadAnchorPublicKey reads a 32-byte Ed25519 public key from a hex file.
func loadAnchorPublicKey(path string) (ed25519.PublicKey, error) {
	raw, err := readHexFile(path)
	if err != nil {
		return nil, err
	}
	if len(raw) != ed25519.PublicKeySize {
		return nil, fmt.Errorf("anchor key %s: expected a %d-byte public key, got %d bytes",
			path, ed25519.PublicKeySize, len(raw))
	}
	return ed25519.PublicKey(raw), nil
}

func readHexFile(path string) ([]byte, error) {
	b, err := os.ReadFile(filepath.Clean(path))
	if err != nil {
		return nil, fmt.Errorf("cannot read key file: %w", err)
	}
	raw, err := hex.DecodeString(strings.TrimSpace(string(b)))
	if err != nil {
		return nil, fmt.Errorf("key file %s is not valid hex: %w", path, err)
	}
	return raw, nil
}
