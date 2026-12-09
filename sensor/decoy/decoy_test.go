package decoy

import (
	"os"
	"path/filepath"
	"runtime"
	"testing"
	"time"
)

func TestPlantRefusesOverwrite(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, ".env")
	if err := os.WriteFile(path, []byte("REAL=credential"), 0o600); err != nil {
		t.Fatal(err)
	}
	s := &State{}
	if err := s.PlantFile("d1", path, "ghp_canary", "fp1"); err == nil {
		t.Fatal("must refuse to overwrite an existing file")
	}
	data, _ := os.ReadFile(path)
	if string(data) != "REAL=credential" {
		t.Fatal("existing file was modified")
	}
}

func TestPlantAndStateRoundTrip(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "canary.env")
	s := &State{}
	if err := s.PlantFile("d1", path, "ghp_canaryvalue", "fp1"); err != nil {
		t.Fatal(err)
	}
	st, err := os.Stat(path)
	// Unix mode bits are meaningless on Windows (ACLs govern access);
	// assert 0600 only where the bits are real.
	if err != nil || (runtime.GOOS != "windows" && st.Mode().Perm() != 0o600) {
		t.Fatalf("canary must be 0600 on unix: %v", err)
	}
	statePath := filepath.Join(dir, "state", "decoys.json")
	if err := s.Save(statePath); err != nil {
		t.Fatal(err)
	}
	loaded, err := Load(statePath)
	if err != nil || len(loaded.Plants) != 1 || loaded.Plants[0].Fingerprint != "fp1" {
		t.Fatalf("state round trip: %+v %v", loaded, err)
	}
	// The state must never contain the value.
	data, _ := os.ReadFile(statePath)
	if string(data) == "" || contains(string(data), "ghp_canaryvalue") {
		t.Fatal("canary value leaked into state")
	}
}

func TestCheckDetectsReadAndRemoval(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "canary.env")
	s := &State{}
	if err := s.PlantFile("d1", path, "ghp_x", "fp1"); err != nil {
		t.Fatal(err)
	}
	// Fresh plant: no touch.
	if touches := s.Check(); len(touches) != 0 {
		t.Fatalf("fresh plant must not flag: %+v", touches)
	}
	// Simulate a read after the plant window.
	s.Plants[0].PlantedAt = time.Now().Add(-10 * time.Second).UnixMilli()
	if _, err := os.ReadFile(path); err != nil {
		t.Fatal(err)
	}
	// atime granularity: force it forward explicitly for determinism.
	future := time.Now().Add(5 * time.Second)
	if err := os.Chtimes(path, future, future); err != nil {
		t.Fatal(err)
	}
	touches := s.Check()
	if len(touches) != 1 || touches[0].Fingerprint != "fp1" {
		t.Fatalf("read must be detected: %+v", touches)
	}
	// Removal is also observable.
	os.Remove(path)
	if touches := s.Check(); len(touches) != 1 {
		t.Fatal("removed canary must flag")
	}
}

func contains(s, sub string) bool {
	return len(s) >= len(sub) && (func() bool {
		for i := 0; i+len(sub) <= len(s); i++ {
			if s[i:i+len(sub)] == sub {
				return true
			}
		}
		return false
	})()
}
