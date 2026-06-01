// Copyright 2026 The opaque-login Authors
// SPDX-License-Identifier: Apache-2.0

// Package opaque wraps the OPAQUE aPAKE protocol (RFC 9807) on top of
// github.com/bytemare/opaque, pinning a single ciphersuite and configuration:
// P256-SHA256 OPRF/AKE, HKDF-SHA-256, HMAC-SHA-256, SHA-256, Argon2id KSF,
// with the fixed context string "opaque-login-demo-v1".
package opaque

import (
	"crypto"
	"crypto/sha256"
	"fmt"

	"github.com/bytemare/ecc"
	"github.com/bytemare/ksf"
	bopaque "github.com/bytemare/opaque"
)

const (
	// devSeedPrefix is prepended to a fixed constant when deriving non-production keys.
	devSeedPrefix = "dev-only-not-for-production"

	// contextString uniquely identifies this deployment's OPAQUE configuration.
	// It MUST exactly match the client's CONTEXT (client/src/opaque.ts) or the
	// AKE transcript differs and every login fails the MAC check.
	contextString = "opaque-login-demo-v1"
)

// DefaultConfig returns the fixed OPAQUE configuration: P256-SHA256 OPRF/AKE,
// HKDF-SHA-256 KDF, HMAC-SHA-256 MAC, SHA-256 Hash, Argon2id KSF.
func DefaultConfig() *bopaque.Configuration {
	return &bopaque.Configuration{
		Context: []byte(contextString),
		KDF:     crypto.SHA256,
		MAC:     crypto.SHA256,
		Hash:    crypto.SHA256,
		KSF:     ksf.Argon2id,
		OPRF:    bopaque.P256Sha256,
		AKE:     bopaque.P256Sha256,
	}
}

// LoadOrGenerateServerKeys constructs a ServerKeyMaterial from the provided
// raw bytes. Pass nil for either argument to fall back to a deterministic
// dev-only key derived from devSeedPrefix.
//
//   - seed is the 32-byte OPRF global seed.
//   - privKeyBytes is the P-256 server private scalar.
//
// nil inputs produce deterministic dev keys — convenient for a demo, but a real
// deployment MUST supply real random key material and log a warning otherwise.
func LoadOrGenerateServerKeys(seed, privKeyBytes []byte) (*bopaque.ServerKeyMaterial, error) {
	cfg := DefaultConfig()

	var oprfSeed []byte
	if len(seed) > 0 {
		oprfSeed = seed
	} else {
		// derive deterministic dev seed
		h := sha256.Sum256([]byte(devSeedPrefix + "-seed"))
		oprfSeed = h[:]
	}

	var privKey *ecc.Scalar
	if len(privKeyBytes) > 0 {
		d, err := cfg.Deserializer()
		if err != nil {
			return nil, fmt.Errorf("opaque deserializer: %w", err)
		}
		privKey, err = d.DecodePrivateKey(privKeyBytes)
		if err != nil {
			return nil, fmt.Errorf("decode server private key: %w", err)
		}
	} else {
		// derive deterministic dev private key from a second fixed hash
		h := sha256.Sum256([]byte(devSeedPrefix + "-privkey"))
		privKey = ecc.Group(bopaque.P256Sha256).NewScalar()
		if err := privKey.Decode(h[:]); err != nil {
			return nil, fmt.Errorf("decode dev private key scalar: %w", err)
		}
	}

	pubKey := ecc.Group(bopaque.P256Sha256).Base().Multiply(privKey)

	return &bopaque.ServerKeyMaterial{
		PrivateKey:     privKey,
		PublicKeyBytes: pubKey.Encode(),
		OPRFGlobalSeed: oprfSeed,
	}, nil
}
