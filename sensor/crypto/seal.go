// Package crypto implements Aperture's PQC-only cryptography (plan §6).
//
// Approved primitives: ML-KEM-1024 (FIPS 203) key establishment,
// AES-256-GCM symmetric encryption, HKDF-SHA-384 key derivation,
// ML-DSA-65/87 (FIPS 204) signatures. Classical asymmetric primitives
// (RSA, ECDH, X25519, Ed25519) are forbidden — see docs/HOUSE-RULES.md
// and scripts/audit-crypto.mjs.
//
// # Seal format v1 (shared with server/src/crypto/seal.ts)
//
//	magic       4 bytes  "APR1"
//	version     1 byte   0x01
//	suite       1 byte   0x01 = ML-KEM-1024 + HKDF-SHA384 + AES-256-GCM
//	kemCT       1568 bytes  ML-KEM-1024 ciphertext
//	nonce       12 bytes   AES-GCM nonce (CSPRNG)
//	ciphertext  rest      AES-256-GCM(plaintext), AAD = header bytes above
//
// The 32-byte ML-KEM shared secret is expanded with HKDF-SHA-384
// (salt = nil, info = "aperture/seal/v1/mlkem1024-aes256gcm") to the
// 32-byte AES key. Fail-closed: any parse/decrypt error returns an error;
// there is no plaintext fallback path.
package crypto

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/mlkem"
	"crypto/rand"
	"crypto/sha512"
	"errors"
	"fmt"
)

const (
	sealMagic      = "APR1"
	sealVersion    = 0x01
	suiteMLKEM1024 = 0x01
	hkdfInfo       = "aperture/seal/v1/mlkem1024-aes256gcm"

	nonceSize  = 12
	headerSize = 4 + 1 + 1 + mlkem.EncapsulationKeySize1024 + nonceSize
)

// CaptureKeyPair is an ML-KEM-1024 keypair for sealing capture/ingest payloads.
// The decapsulation (private) key belongs ONLY in an authorized vault — never
// on endpoints, never in git.
type CaptureKeyPair struct {
	Decapsulation *mlkem.DecapsulationKey1024
}

// GenerateCaptureKey generates a fresh ML-KEM-1024 capture keypair.
func GenerateCaptureKey() (*CaptureKeyPair, error) {
	dk, err := mlkem.GenerateKey1024()
	if err != nil {
		return nil, fmt.Errorf("mlkem keygen: %w", err)
	}
	return &CaptureKeyPair{Decapsulation: dk}, nil
}

// PublicBytes returns the 1568-byte encapsulation (public) key encoding.
func (k *CaptureKeyPair) PublicBytes() []byte {
	return k.Decapsulation.EncapsulationKey().Bytes()
}

// PrivateSeed returns the 64-byte decapsulation seed. Handle as a secret:
// store only in an authorized vault.
func (k *CaptureKeyPair) PrivateSeed() []byte {
	return k.Decapsulation.Bytes()
}

// ParsePublicKey parses a 1568-byte ML-KEM-1024 encapsulation key.
func ParsePublicKey(b []byte) (*mlkem.EncapsulationKey1024, error) {
	ek, err := mlkem.NewEncapsulationKey1024(b)
	if err != nil {
		return nil, fmt.Errorf("parse mlkem public key: %w", err)
	}
	return ek, nil
}

// ParsePrivateSeed restores a decapsulation key from its 64-byte seed.
func ParsePrivateSeed(seed []byte) (*mlkem.DecapsulationKey1024, error) {
	dk, err := mlkem.NewDecapsulationKey1024(seed)
	if err != nil {
		return nil, fmt.Errorf("parse mlkem private seed: %w", err)
	}
	return dk, nil
}

func deriveAESKey(sharedSecret []byte) ([]byte, error) {
	return hkdf.Key(sha512.New384, sharedSecret, nil, hkdfInfo, 32)
}

// Seal encrypts plaintext to an ML-KEM-1024 encapsulation key.
// Every call uses a fresh ephemeral encapsulation (capture contract).
func Seal(ek *mlkem.EncapsulationKey1024, plaintext []byte) ([]byte, error) {
	sharedSecret, kemCT := ek.Encapsulate()
	key, err := deriveAESKey(sharedSecret)
	if err != nil {
		return nil, fmt.Errorf("hkdf: %w", err)
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, fmt.Errorf("aes: %w", err)
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, fmt.Errorf("gcm: %w", err)
	}
	nonce := make([]byte, nonceSize)
	if _, err := rand.Read(nonce); err != nil {
		return nil, fmt.Errorf("nonce: %w", err)
	}

	out := make([]byte, 0, headerSize+len(plaintext)+gcm.Overhead())
	out = append(out, sealMagic...)
	out = append(out, sealVersion, suiteMLKEM1024)
	out = append(out, kemCT...)
	out = append(out, nonce...)
	header := out[:headerSize]
	out = gcm.Seal(out, nonce, plaintext, header)
	return out, nil
}

// Open decrypts a seal-v1 blob. Fail-closed: malformed headers, wrong suite,
// or authentication failure all return errors — never partial plaintext.
func Open(dk *mlkem.DecapsulationKey1024, blob []byte) ([]byte, error) {
	if len(blob) < headerSize+16 {
		return nil, errors.New("seal: blob too short")
	}
	if string(blob[:4]) != sealMagic {
		return nil, errors.New("seal: bad magic")
	}
	if blob[4] != sealVersion {
		return nil, fmt.Errorf("seal: unsupported version %d", blob[4])
	}
	if blob[5] != suiteMLKEM1024 {
		return nil, fmt.Errorf("seal: unsupported suite %d", blob[5])
	}
	header := blob[:headerSize]
	kemCT := blob[6 : 6+mlkem.EncapsulationKeySize1024]
	nonce := blob[6+mlkem.EncapsulationKeySize1024 : headerSize]
	ciphertext := blob[headerSize:]

	sharedSecret, err := dk.Decapsulate(kemCT)
	if err != nil {
		return nil, fmt.Errorf("decapsulate: %w", err)
	}
	key, err := deriveAESKey(sharedSecret)
	if err != nil {
		return nil, fmt.Errorf("hkdf: %w", err)
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, fmt.Errorf("aes: %w", err)
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, fmt.Errorf("gcm: %w", err)
	}
	plaintext, err := gcm.Open(nil, nonce, ciphertext, header)
	if err != nil {
		return nil, fmt.Errorf("seal: authentication failed: %w", err)
	}
	return plaintext, nil
}
