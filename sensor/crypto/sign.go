// ML-DSA signatures (FIPS 204) for policy bundles, update manifests,
// air-gapped export bundles, and audit checkpoints (plan §6.2).
//
// Signatures are pure ML-DSA (no pre-hash): the message is signed as-is.
// ML-DSA-65 for operational keys, ML-DSA-87 for release roots.
// Encoding: raw FIPS 204 public-key / signature bytes (no ASN.1 wrapper),
// matching server/src/crypto/sign.ts.
package crypto

import (
	"crypto/mldsa"
	"fmt"
)

// SignParams selects the ML-DSA parameter set.
type SignParams int

const (
	MLDSA65 SignParams = 65
	MLDSA87 SignParams = 87
)

func params(p SignParams) (mldsa.Parameters, error) {
	switch p {
	case MLDSA65:
		return mldsa.MLDSA65(), nil
	case MLDSA87:
		return mldsa.MLDSA87(), nil
	default:
		return mldsa.Parameters{}, fmt.Errorf("mldsa: unsupported parameter set %d", p)
	}
}

// SignKeyPair is an ML-DSA keypair. Private seeds belong in a vault/HSM.
type SignKeyPair struct {
	private *mldsa.PrivateKey
}

// GenerateSignKey generates an ML-DSA keypair for the given parameter set.
func GenerateSignKey(p SignParams) (*SignKeyPair, error) {
	mp, err := params(p)
	if err != nil {
		return nil, err
	}
	sk, err := mldsa.GenerateKey(mp)
	if err != nil {
		return nil, fmt.Errorf("mldsa keygen: %w", err)
	}
	return &SignKeyPair{private: sk}, nil
}

// GenerateSignKeyFromSeed reconstructs a keypair from its 32-byte seed
// (deterministic — release signing from a vault-held seed).
func GenerateSignKeyFromSeed(p SignParams, seed []byte) (*SignKeyPair, error) {
	mp, err := params(p)
	if err != nil {
		return nil, err
	}
	sk, err := mldsa.NewPrivateKey(mp, seed)
	if err != nil {
		return nil, fmt.Errorf("mldsa seed: %w", err)
	}
	return &SignKeyPair{private: sk}, nil
}

// PublicBytes returns the raw FIPS 204 public-key encoding.
func (k *SignKeyPair) PublicBytes() []byte { return k.private.PublicKey().Bytes() }

// PrivateSeed returns the 32-byte private seed. Handle as a secret.
func (k *SignKeyPair) PrivateSeed() []byte { return k.private.Bytes() }

// Sign produces a pure ML-DSA signature over message (deterministic mode —
// reproducible signatures, no RNG dependency; matches the TS side).
func (k *SignKeyPair) Sign(message []byte) ([]byte, error) {
	sig, err := k.private.SignDeterministic(message, nil)
	if err != nil {
		return nil, fmt.Errorf("mldsa sign: %w", err)
	}
	return sig, nil
}

// VerifySign checks a pure ML-DSA signature. Fail-closed: any error means
// the message MUST be rejected (unsigned policy is never acted on).
func VerifySign(p SignParams, publicBytes, message, signature []byte) error {
	mp, err := params(p)
	if err != nil {
		return err
	}
	pk, err := mldsa.NewPublicKey(mp, publicBytes)
	if err != nil {
		return fmt.Errorf("mldsa public key: %w", err)
	}
	if err := mldsa.Verify(pk, message, signature, nil); err != nil {
		return fmt.Errorf("mldsa verify: %w", err)
	}
	return nil
}
