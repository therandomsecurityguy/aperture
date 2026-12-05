// verify-release verifies a file against its ML-DSA-87 signature using
// the committed release public key (contract/release-signing.pub).
//
// Usage: aperture-sensor verify-release <file> <file.sig> [pubkey]
// The embedded default key is the repo's committed release root.
package main

import (
	"encoding/base64"
	"fmt"
	"os"

	"github.com/aperture-security/aperture/sensor/crypto"
)

func decodeB64(s string) ([]byte, error) {
	return base64.StdEncoding.DecodeString(s)
}

func cmdVerifyRelease(args []string) error {
	if len(args) < 2 {
		return fmt.Errorf("verify-release: usage: verify-release <file> <file.sig> [pubkey-b64-file]")
	}
	data, err := os.ReadFile(args[0])
	if err != nil {
		return err
	}
	sig, err := os.ReadFile(args[1])
	if err != nil {
		return err
	}
	var pub []byte
	if len(args) >= 3 {
		pub, err = os.ReadFile(args[2])
		if err != nil {
			return err
		}
	} else {
		pub, err = decodeB64(releaseSigningPubB64)
		if err != nil {
			return fmt.Errorf("embedded release key: %w", err)
		}
	}
	if err := crypto.VerifySign(crypto.MLDSA87, pub, data, sig); err != nil {
		return fmt.Errorf("SIGNATURE INVALID — do not use this release: %w", err)
	}
	fmt.Printf("OK: %s verified against the ML-DSA-87 release key\n", args[0])
	return nil
}
