# CI minute budget & self-hosted option

## Why the free-plan minutes ran out

GitHub bills runner minutes by OS multiplier on the free plan:
**Linux 1× · Windows 2× · macOS 10×**. The original CI ran the full
3-OS matrix on every PR; each macOS leg (~5–9 min wall) cost 50–90
billed minutes. Nine PRs plus reruns consumed ~90% of the 2,000-minute
allowance, almost entirely macOS.

## Current policy (implemented in ci.yml)

| Trigger | Matrix | Approx billed minutes |
|---|---|---|
| Pull request | Linux only (all jobs) | ~15–20 |
| Push to main (merge) | Full 3-OS matrix | ~80–120 |
| Nightly 06:00 UTC | Full 3-OS matrix | ~80–120 |

- PRs still cross-compile **all six OS/arch targets** and enforce the
  binary size budget — only native macOS/Windows *test execution* moves
  to merge/nightly.
- `concurrency: cancel-in-progress` kills superseded runs on the same
  branch (force-pushes during review no longer double-bill).
- OS-specific test failures are caught at merge time, before release,
  and nightly catches drift between merges.

Estimated steady state: ~10 PRs/month (~200) + ~20 merges (~2,000)…
if merge volume is high, drop the main-push matrix to Linux-only too
and rely on nightly for OS coverage (change the matrix expression to
`github.event_name == 'schedule'`). That caps usage at roughly
200 (PRs) + 30×100 (nightly) ≈ within budget only at low merge volume;
for heavy activity, self-host.

## Self-hosted option (recommended for this project)

Self-hosted runners are **free and unmetered** on any plan, and this
repo's author already develops on an Apple Silicon Mac — the exact
hardware the expensive macOS leg rents.

Setup (one-time, ~5 minutes):

1. Repo → Settings → Actions → Runners → **New self-hosted runner**
   (macOS ARM64). Follow the download/configure instructions; install
   as a launchd service so it survives reboots:
   ```bash
   ./config.sh --url https://github.com/<owner>/aperture --token <TOKEN> --labels self-hosted,macos,arm64
   ./svc.sh install && ./svc.sh start
   ```
2. Change the macOS matrix entry from `macos-15-intel` to
   `[self-hosted, macos, arm64]`.
3. Optional: add a Linux box/VM with labels `self-hosted,linux` and a
   Windows machine similarly; the matrix can then be entirely
   self-hosted and the hosted-minute spend drops to ~0.

Security notes (public repo):
- **Never run self-hosted runners on `pull_request` from forks** — fork
  PRs execute untrusted code on your hardware. Keep PRs on hosted
  Linux runners (current policy already does this) and restrict
  self-hosted jobs to `push`/`schedule` on the trusted repo, or require
  approval for first-time contributors (Settings → Actions → Fork pull
  request workflows).
- Run the runner under a dedicated non-admin user; the sensor tests
  only write to temp dirs, but treat the runner as compromised-by-design.
- This Mac already runs the sensor's launchd collector in dev; the
  runner service is independent and can be stopped with `./svc.sh stop`.

## Quick levers if minutes get tight again

1. Matrix expression → schedule-only (nightly OS coverage).
2. Disable the nightly cron during quiet weeks.
3. `paths:` filters so docs-only PRs skip CI entirely.
4. Move the Postgres service container to the self-hosted Linux runner.
