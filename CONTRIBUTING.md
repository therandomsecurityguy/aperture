# Contributing to Aperture

Thanks for your interest. Aperture is a security tool — correctness and
privacy invariants matter more than feature velocity.

## Ground rules

Read [`docs/HOUSE-RULES.md`](docs/HOUSE-RULES.md) first. The non-negotiables:

- **PQC-only crypto.** No RSA/ECDH/ECDSA/X25519/Ed25519 in controlled
  code paths. `node scripts/audit-crypto.mjs` must pass.
- **Privacy invariants.** Raw secrets never ship; prompt text never
  lands in the database; evidence is bounded and redacted.
- **Schema changes touch three places in one commit:** server Zod,
  Go mirror, and the shared `contract/` fixtures.
- **Migrations are append-only.** Add the manifest line; never edit a
  shipped migration.
- **Fail closed.** Enforcement, capture, and push paths must never
  degrade into silent allowance.

## Workflow

1. Fork + branch from `main`.
2. Make your change with tests. DB-backed tests need a disposable
   Postgres (`APERTURE_TEST_DB_URL`); they skip without it.
3. Run the gates locally:
   ```bash
   cd sensor && go vet ./... && go test ./...
   cd server && npm test && npm run typecheck && npm run lint
   cd web && npm run build
   node scripts/interop.mjs && node scripts/audit-crypto.mjs
   ```
   Clear the eslint cache (`rm -rf server/node_modules/.cache/eslint`)
   before pushing — a warm cache can mask errors CI will catch.
4. Open a PR. CI runs Linux-only on PRs; the full OS matrix runs on
   merge and nightly.

## Adding a source adapter

Implement `sources.Adapter`, register it in the CLI adapter list, add a
registry bundle for all three OSes, and write fixture tests covering the
source's known correctness traps (dedup keys, token semantics, cache
splits). Degrade with warnings — a broken source must never look like a
clean machine.

## Reporting security issues

See [`SECURITY.md`](SECURITY.md) — please use private reporting.

## License

By contributing, you agree your contributions are licensed under the
BSD 3-Clause license (see `LICENSE`).
