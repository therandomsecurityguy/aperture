// Package capture implements opt-in sealed transcript upload (plan §6.2).
//
// The sensor seals content ON DEVICE with the server's ML-KEM-1024
// capture public key; only ciphertext leaves the machine. Fail-closed:
// no public key configured ⇒ no capture, never a plaintext fallback.
package capture

import (
	"bytes"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	apcrypto "github.com/aperture-security/aperture/sensor/crypto"
)

// Client uploads sealed capture blobs.
type Client struct {
	serverURL string
	token     string
	publicKey []byte
	http      *http.Client
}

// NewClient validates config; fails closed without a capture key.
func NewClient(serverURL, token string, publicKey []byte) (*Client, error) {
	if len(publicKey) != 1568 {
		return nil, fmt.Errorf("capture: ML-KEM-1024 public key required (1568 bytes) — fail closed, no plaintext capture")
	}
	if serverURL == "" || token == "" {
		return nil, fmt.Errorf("capture: server URL and token required")
	}
	return &Client{
		serverURL: strings.TrimRight(serverURL, "/"),
		token:     token,
		publicKey: publicKey,
		http:      &http.Client{Timeout: 120 * time.Second},
	}, nil
}

// Upload seals plaintext on device and ships the ciphertext.
func (c *Client) Upload(sessionID, kind string, plaintext []byte) error {
	ek, err := apcrypto.ParsePublicKey(c.publicKey)
	if err != nil {
		return err
	}
	sealed, err := apcrypto.Seal(ek, plaintext)
	if err != nil {
		return err
	}
	req, err := http.NewRequest(http.MethodPost, c.serverURL+"/api/v1/capture", bytes.NewReader(sealed))
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+c.token)
	req.Header.Set("Content-Type", "application/octet-stream")
	req.Header.Set("X-Aperture-Session-Id", sessionID)
	req.Header.Set("X-Aperture-Capture-Kind", kind)
	resp, err := c.http.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("capture: server %d: %s", resp.StatusCode, strings.TrimSpace(string(body)))
	}
	return nil
}
