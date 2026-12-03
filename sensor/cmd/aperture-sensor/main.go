// aperture-sensor — Aperture endpoint sensor (Phase 0 skeleton).
//
// Phase 0 commands: paths (registry discovery), capture keygen/verify
// helpers, contract validation. Scanning/push/collector land in Phase 1.
package main

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"os"

	"github.com/aperture-security/aperture/sensor/contract"
	"github.com/aperture-security/aperture/sensor/crypto"
	"github.com/aperture-security/aperture/sensor/paths"
)

func usage() {
	fmt.Fprint(os.Stderr, `aperture-sensor — agentic security observability (Phase 0)

Usage:
  aperture-sensor paths [--json]           discover known source paths on this machine
  aperture-sensor paths --all [--json]     list the full registry (all OSes)
  aperture-sensor capture keygen           generate an ML-KEM-1024 capture keypair
  aperture-sensor validate <batch.json>    validate an ingest batch against schema v1
`)
}

func main() {
	args := os.Args[1:]
	if len(args) == 0 {
		usage()
		os.Exit(2)
	}
	jsonOut := false
	for _, a := range args {
		if a == "--json" {
			jsonOut = true
		}
	}
	var err error
	switch args[0] {
	case "paths":
		err = cmdPaths(jsonOut, contains(args, "--all"))
	case "capture":
		if len(args) > 1 && args[1] == "keygen" {
			err = cmdCaptureKeygen()
		} else {
			usage()
			os.Exit(2)
		}
	case "validate":
		if len(args) < 2 {
			usage()
			os.Exit(2)
		}
		err = cmdValidate(args[1])
	default:
		usage()
		os.Exit(2)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		os.Exit(1)
	}
}

func contains(xs []string, s string) bool {
	for _, x := range xs {
		if x == s {
			return true
		}
	}
	return false
}

func cmdPaths(jsonOut, all bool) error {
	if all {
		type entry struct {
			Slug        string              `json:"slug"`
			Description string              `json:"description"`
			Kind        string              `json:"kind"`
			Candidates  map[paths.OS][]string `json:"candidates"`
		}
		var out []entry
		for _, b := range paths.KnownPaths {
			out = append(out, entry{b.Slug, b.Description, string(b.Kind), b.Candidates})
		}
		return emitJSON(out)
	}
	discovered := paths.Discover()
	if jsonOut {
		type entry struct {
			Slug     string `json:"slug"`
			Kind     string `json:"kind"`
			Resolved string `json:"resolved"`
		}
		out := make([]entry, 0, len(discovered))
		for _, d := range discovered {
			out = append(out, entry{d.Bundle.Slug, string(d.Bundle.Kind), d.Resolved})
		}
		return emitJSON(out)
	}
	if len(discovered) == 0 {
		fmt.Println("no known source paths found on this machine")
		return nil
	}
	for _, d := range discovered {
		fmt.Printf("%-32s %-12s %s\n", d.Bundle.Slug, d.Bundle.Kind, d.Resolved)
	}
	return nil
}

func cmdCaptureKeygen() error {
	kp, err := crypto.GenerateCaptureKey()
	if err != nil {
		return err
	}
	fmt.Println("# ML-KEM-1024 capture keypair (FIPS 203).")
	fmt.Println("# PRIVATE SEED: store ONLY in an authorized vault. Never on endpoints, never in git.")
	fmt.Println("APERTURE_CAPTURE_PUBLIC_KEY=" + base64.StdEncoding.EncodeToString(kp.PublicBytes()))
	fmt.Println("APERTURE_CAPTURE_PRIVATE_SEED=" + base64.StdEncoding.EncodeToString(kp.PrivateSeed()))
	return nil
}

func cmdValidate(path string) error {
	b, err := contract.LoadBatch(path)
	if err != nil {
		return err
	}
	fmt.Printf("ok: %s (%d sessions, schema v%d)\n", path, len(b.Sessions), b.SchemaVersion)
	return nil
}

func emitJSON(v any) error {
	enc := json.NewEncoder(os.Stdout)
	enc.SetIndent("", "  ")
	return enc.Encode(v)
}
