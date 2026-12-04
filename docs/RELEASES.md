# Release cycle

**Cadence: one release every 5 commits on `main`** (first-parent count —
merged PRs and direct commits each count once).

## How it works

`.github/workflows/release.yml` runs on every push to `main`:

1. Counts first-parent commits.
2. When the count crosses a new multiple of 5 (and that count hasn't
   been released yet — guarded by a `release-count-N` marker tag), it:
   - builds all 6 sensor binaries (darwin/linux/windows × amd64/arm64),
   - generates `SHA256SUMS.txt`,
   - writes release notes from the commits since the previous tag,
   - tags `v0.<count/5>.0` and publishes a GitHub release with assets.
3. `workflow_dispatch` with `force: true` cuts a release on demand.

Versioning: `v0.MINOR.0` where MINOR = release number. Pre-1.0 while the
schema/API stabilizes; bump to v1 when the ingest contract freezes.

## Current state

main is at 16 first-parent commits. Releases due:

| Count | Version | Contents |
|---|---|---|
| 5 | v0.1.0 | Phase 0–1 foundations (backfilled tag) |
| 10 | v0.2.0 | Phase 2 security lens (backfilled tag) |
| 15 | v0.3.0 | Phase 3–4 governance + enforcement (backfilled tag) |
| 20 | v0.4.0 | next automatic release (React dashboard et al.) |

Backfilled tags mark historical boundaries; the first release with
built assets is cut at the next multiple of 5 (or forced manually).

## Security note

Release binaries are unsigned in v0 (checksums only). Apple notarization
and Windows Authenticode are platform-imposed classical signatures;
per plan §6.3 an ML-DSA release signature will accompany them when
signing infrastructure lands. Verify SHA256SUMS.txt until then.
