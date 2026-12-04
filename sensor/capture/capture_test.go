package capture

import (
	"io"
	"net/http"
	"net/http/httptest"
	"testing"

	apcrypto "github.com/aperture-security/aperture/sensor/crypto"
)

func TestFailClosedWithoutKey(t *testing.T) {
	if _, err := NewClient("https://x.example", "tok", nil); err == nil {
		t.Fatal("must fail closed without a capture key")
	}
	if _, err := NewClient("https://x.example", "tok", []byte("short")); err == nil {
		t.Fatal("must reject a malformed key")
	}
}

func TestUploadSealsOnDevice(t *testing.T) {
	kp, _ := apcrypto.GenerateCaptureKey()
	var got []byte
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("X-Aperture-Session-Id") != "sess_x" || r.Header.Get("X-Aperture-Capture-Kind") != "transcript" {
			w.WriteHeader(422)
			return
		}
		got, _ = io.ReadAll(r.Body)
		w.WriteHeader(200)
	}))
	defer srv.Close()

	c, err := NewClient(srv.URL, "tok", kp.PublicBytes())
	if err != nil {
		t.Fatal(err)
	}
	secret := []byte("full transcript content — must never appear in transit")
	if err := c.Upload("sess_x", "transcript", secret); err != nil {
		t.Fatal(err)
	}
	// What the server received must be ciphertext, openable only by the seed.
	if string(got) == string(secret) {
		t.Fatal("plaintext shipped!")
	}
	plain, err := apcrypto.Open(kp.Decapsulation, got)
	if err != nil {
		t.Fatal("server blob must be a valid seal:", err)
	}
	if string(plain) != string(secret) {
		t.Fatal("round trip mismatch")
	}
}
