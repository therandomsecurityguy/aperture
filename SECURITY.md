# Security policy

## Reporting a vulnerability

Please report suspected vulnerabilities **privately** via GitHub's
[private vulnerability reporting](https://github.com/therandomsecurityguy/aperture/security/advisories/new)
on this repository. Do not open public issues for security problems.

Include: affected component (sensor / server / web / release pipeline),
reproduction steps, and impact. We aim to acknowledge within 7 days.

## Scope notes

- Aperture is a security tool; its own attack surface matters. Areas of
  particular interest: seal-format handling, ingest validation,
  enforcement fail-closed paths, token handling, and the release
  signature chain.
- The cryptography is **PQC-only by policy** (ML-KEM-1024, ML-DSA-65/87,
  AES-256-GCM). Reports of classical asymmetric primitives in controlled
  code paths are in scope — CI audits for this, but escapes are bugs.
- Platform code signing (Apple notarization, Windows Authenticode) is a
  documented classical exception; the ML-DSA release signature is the
  project's own trust anchor.

## Supported versions

The latest released minor version receives security fixes. Releases are
cut every 5 commits to main; see `docs/RELEASES.md`.
