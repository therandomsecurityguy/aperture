package crypto

import (
	"bytes"
	"testing"
)

func TestSignKeyFromSeedDeterministic(t *testing.T) {
	kp, err := GenerateSignKey(MLDSA87)
	if err != nil {
		t.Fatal(err)
	}
	restored, err := GenerateSignKeyFromSeed(MLDSA87, kp.PrivateSeed())
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(kp.PublicBytes(), restored.PublicBytes()) {
		t.Fatal("seed reconstruction must yield the same public key")
	}
	msg := []byte("release checksums")
	sig, _ := restored.Sign(msg)
	if err := VerifySign(MLDSA87, kp.PublicBytes(), msg, sig); err != nil {
		t.Fatal("restored key signature must verify against original public key:", err)
	}
	if _, err := GenerateSignKeyFromSeed(MLDSA87, []byte("short")); err == nil {
		t.Fatal("bad seed must fail")
	}
}
