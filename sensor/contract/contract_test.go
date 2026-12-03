package contract

import (
	"path/filepath"
	"testing"
)

const fixtureDir = "../../contract/events"

func TestValidFixture(t *testing.T) {
	b, err := LoadBatch(filepath.Join(fixtureDir, "batch-valid-001.json"))
	if err != nil {
		t.Fatal(err)
	}
	if len(b.Sessions) != 1 || len(b.Sessions[0].Actions) != 4 {
		t.Fatalf("unexpected fixture shape: %d sessions", len(b.Sessions))
	}
}

func TestInvalidFixturesRejected(t *testing.T) {
	for _, name := range []string{
		"batch-invalid-kind.json",       // kind "shell" not in taxonomy
		"batch-invalid-raw-secret.json", // unmasked credential value
	} {
		if _, err := LoadBatch(filepath.Join(fixtureDir, name)); err == nil {
			t.Fatalf("%s must be rejected", name)
		}
	}
}

func TestBoundsEnforced(t *testing.T) {
	b, err := LoadBatch(filepath.Join(fixtureDir, "batch-valid-001.json"))
	if err != nil {
		t.Fatal(err)
	}
	// Over-long redacted input must fail (on-device redaction bound).
	long := make([]byte, 501)
	for i := range long {
		long[i] = 'x'
	}
	b.Sessions[0].Actions[1].Input = string(long)
	if err := Validate(b); err == nil {
		t.Fatal("input >500 chars must be rejected")
	}
}
