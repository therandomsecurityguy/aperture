// sign-release signs a checksums file with ML-DSA-87 (release root key).
// The private seed comes from APERTURE_RELEASE_SIGNING_SEED (vault/CI
// secret); the public key is committed at contract/release-signing.pub
// so anyone can verify without trusting the release channel.
//
// Usage: go run ./cmd/sign-release <SHA256SUMS.txt> <out.sig>
package main

import (
	"encoding/base64"
	"fmt"
	"os"

	"github.com/aperture-security/aperture/sensor/crypto"
)

func main() {
	if len(os.Args) != 3 {
		fmt.Fprintln(os.Stderr, "usage: sign-release <file> <out.sig>")
		os.Exit(2)
	}
	seedB64 := os.Getenv("APERTURE_RELEASE_SIGNING_SEED")
	if seedB64 == "" {
		fmt.Fprintln(os.Stderr, "APERTURE_RELEASE_SIGNING_SEED not set — fail closed, unsigned release refused")
		os.Exit(1)
	}
	seed, err := base64.StdEncoding.DecodeString(seedB64)
	if err != nil || len(seed) != 32 {
		fmt.Fprintln(os.Stderr, "APERTURE_RELEASE_SIGNING_SEED must be base64 of a 32-byte ML-DSA seed")
		os.Exit(1)
	}
	data, err := os.ReadFile(os.Args[1])
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	// Reconstruct the key from the seed (deterministic) and sign.
	kp, err := crypto.GenerateSignKeyFromSeed(crypto.MLDSA87, seed)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	sig, err := kp.Sign(data)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	if err := os.WriteFile(os.Args[2], sig, 0o644); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	fmt.Printf("signed %s (%d bytes) with ML-DSA-87\n", os.Args[1], len(sig))
}
