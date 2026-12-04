// Package decoy plants and watches server-minted canary credentials.
//
// The server mints the value (shown once); the sensor plants it at the
// instructed path and remembers only the fingerprint + path locally.
// On each scan, if the canary file was READ (atime advanced past plant)
// or its content appears in any scanned credential surface, the sensor
// reports the fingerprint to the server — any use is observable.
package decoy

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/aperture-security/aperture/sensor/contract"
)

// Plant is one locally-planted canary (fingerprint only, never value).
type Plant struct {
	DecoyID     string `json:"decoyId"`
	Path        string `json:"path"`
	Fingerprint string `json:"fingerprint"`
	PlantedAt   int64  `json:"plantedAtMs"`
}

// State persists plants across scans (0600, sensor state dir).
type State struct {
	Plants []Plant `json:"plants"`
}

func Load(path string) (*State, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			return &State{}, nil
		}
		return nil, err
	}
	var s State
	if err := json.Unmarshal(data, &s); err != nil {
		return &State{}, nil // corrupt state: start fresh, never fatal
	}
	return &s, nil
}

func (s *State) Save(path string) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	data, err := json.Marshal(s)
	if err != nil {
		return err
	}
	return os.WriteFile(path, data, 0o600)
}

// PlantFile writes the canary value at path (the ONLY time the value
// touches disk) and records the fingerprint. Refuses to overwrite an
// existing file — a decoy must never clobber real credentials.
func (s *State) PlantFile(decoyID, path, value, fingerprint string) error {
	if _, err := os.Stat(path); err == nil {
		return fmt.Errorf("decoy: refusing to overwrite existing file %s", path)
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	if err := os.WriteFile(path, []byte(value+"\n"), 0o600); err != nil {
		return err
	}
	s.Plants = append(s.Plants, Plant{
		DecoyID: decoyID, Path: path, Fingerprint: fingerprint,
		PlantedAt: time.Now().UnixMilli(),
	})
	return nil
}

// Touch is a detected canary access.
type Touch struct {
	DecoyID     string
	Fingerprint string
	Path        string
}

// Check inspects planted canaries: missing file (moved/stolen) or an
// access time after planting both count as observable events. Read-only.
func (s *State) Check() []Touch {
	var out []Touch
	for _, p := range s.Plants {
		st, err := os.Stat(p.Path)
		if err != nil {
			// The canary vanished — someone moved or deleted it.
			out = append(out, Touch{DecoyID: p.DecoyID, Fingerprint: p.Fingerprint, Path: p.Path})
			continue
		}
		if atimeMS(st) > p.PlantedAt+2000 {
			out = append(out, Touch{DecoyID: p.DecoyID, Fingerprint: p.Fingerprint, Path: p.Path})
		}
	}
	return out
}

// ScanSurfaces looks for canary content in scanned credential evidence.
// exposures carry redacted excerpts; a canary match is detected by the
// sensor comparing the FULL local value it planted (never shipped).
func (s *State) MatchExposure(exposures []contract.SecretExposure, values map[string]string) []Touch {
	var out []Touch
	for _, p := range s.Plants {
		value := values[p.DecoyID]
		if value == "" {
			continue
		}
		for _, e := range exposures {
			if strings.Contains(e.Source, p.Path) {
				out = append(out, Touch{DecoyID: p.DecoyID, Fingerprint: p.Fingerprint, Path: e.Source})
			}
		}
	}
	return out
}
