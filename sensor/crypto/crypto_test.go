package crypto

import (
	"bytes"
	"testing"
)

func TestSealOpenRoundTrip(t *testing.T) {
	kp, err := GenerateCaptureKey()
	if err != nil {
		t.Fatal(err)
	}
	ek, err := ParsePublicKey(kp.PublicBytes())
	if err != nil {
		t.Fatal(err)
	}
	for _, pt := range [][]byte{
		{},
		[]byte("hello aperture"),
		bytes.Repeat([]byte{0xAB}, 1<<16),
	} {
		blob, err := Seal(ek, pt)
		if err != nil {
			t.Fatal(err)
		}
		got, err := Open(kp.Decapsulation, blob)
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(got, pt) {
			t.Fatalf("round trip mismatch (len %d)", len(pt))
		}
	}
}

func TestSealFreshEncapsulationEachCall(t *testing.T) {
	kp, _ := GenerateCaptureKey()
	ek, _ := ParsePublicKey(kp.PublicBytes())
	a, _ := Seal(ek, []byte("same"))
	b, _ := Seal(ek, []byte("same"))
	if bytes.Equal(a, b) {
		t.Fatal("seal must use a fresh ephemeral encapsulation per call")
	}
}

func TestOpenFailClosed(t *testing.T) {
	kp, _ := GenerateCaptureKey()
	ek, _ := ParsePublicKey(kp.PublicBytes())
	blob, _ := Seal(ek, []byte("secret payload"))

	// Wrong key.
	other, _ := GenerateCaptureKey()
	if _, err := Open(other.Decapsulation, blob); err == nil {
		t.Fatal("open with wrong key must fail")
	}
	// Tampered ciphertext (flip last byte — GCM tag).
	bad := append([]byte(nil), blob...)
	bad[len(bad)-1] ^= 0xFF
	if _, err := Open(kp.Decapsulation, bad); err == nil {
		t.Fatal("tampered blob must fail authentication")
	}
	// Tampered header (AAD covers it).
	bad2 := append([]byte(nil), blob...)
	bad2[5] = 0x02
	if _, err := Open(kp.Decapsulation, bad2); err == nil {
		t.Fatal("tampered suite byte must fail")
	}
	// Truncated / garbage.
	if _, err := Open(kp.Decapsulation, blob[:10]); err == nil {
		t.Fatal("short blob must fail")
	}
	if _, err := Open(kp.Decapsulation, []byte("NOPE")); err == nil {
		t.Fatal("bad magic must fail")
	}
}

func TestPrivateSeedRoundTrip(t *testing.T) {
	kp, _ := GenerateCaptureKey()
	dk, err := ParsePrivateSeed(kp.PrivateSeed())
	if err != nil {
		t.Fatal(err)
	}
	ek, _ := ParsePublicKey(kp.PublicBytes())
	blob, _ := Seal(ek, []byte("escrow test"))
	if _, err := Open(dk, blob); err != nil {
		t.Fatal("restored seed must decapsulate:", err)
	}
}

func TestSignVerify(t *testing.T) {
	for _, p := range []SignParams{MLDSA65, MLDSA87} {
		kp, err := GenerateSignKey(p)
		if err != nil {
			t.Fatal(err)
		}
		msg := []byte("policy bundle v1")
		sig, err := kp.Sign(msg)
		if err != nil {
			t.Fatal(err)
		}
		if err := VerifySign(p, kp.PublicBytes(), msg, sig); err != nil {
			t.Fatal("verify:", err)
		}
		// Deterministic signing.
		sig2, _ := kp.Sign(msg)
		if !bytes.Equal(sig, sig2) {
			t.Fatal("deterministic mode must produce identical signatures")
		}
		// Fail-closed: wrong message, tampered signature, wrong key.
		if err := VerifySign(p, kp.PublicBytes(), []byte("other"), sig); err == nil {
			t.Fatal("wrong message must fail verify")
		}
		bad := append([]byte(nil), sig...)
		bad[0] ^= 0xFF
		if err := VerifySign(p, kp.PublicBytes(), msg, bad); err == nil {
			t.Fatal("tampered signature must fail verify")
		}
		other, _ := GenerateSignKey(p)
		if err := VerifySign(p, other.PublicBytes(), msg, sig); err == nil {
			t.Fatal("wrong key must fail verify")
		}
	}
}
