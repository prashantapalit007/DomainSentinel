# Changelog

All notable changes to this project are documented here.
The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/)
and the project uses [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added
- Test suite (`tests/`, 42 tests) covering domain validation, zone-file
  writing, BIND log parsing, statistics and the dashboard endpoints.
- Continuous integration (`.github/workflows/ci.yml`): ruff + shellcheck
  lint, pytest on Python 3.11/3.12, Docker image build.
- Project tooling: `pyproject.toml` (ruff, pytest), `requirements-dev.txt`,
  `.editorconfig`.
- Community files: `CONTRIBUTING.md`, `SECURITY.md`, `CODE_OF_CONDUCT.md`.
- Issue and pull request templates, Dependabot configuration.
- OCI image labels in the Dockerfile.
- `GET /api/stats` JSON endpoint; the dashboard auto-refreshes its live
  values every 10 s (pausable, pauses automatically in background tabs).
- Threat-intel feeds: URLhaus (via the malware-filter domains mirror),
  OpenPhish, StevenBlack and the AdGuard DNS filter are fetched hourly in the
  background. New domains land in a
  "Pending review" queue — approve or reject per domain or in bulk — and
  approved entries join the blocklist with a source badge. Each feed card
  has a "Sync now" button; `FEED_REFRESH_MINUTES` sets the interval and
  `FEEDS_ENABLED=0` disables the syncer.

### Changed
- Redesigned dashboard UI: sticky header with status pill, icon stat cards,
  refined tables with activity bars, client-side filters for both policy
  lists, polished dark mode, fully responsive; `docs/dashboard.png` updated.

### Fixed
- The dashboard no longer fails with a server error when the data directory
  has no zone files yet (e.g. a fresh `DNSFW_DATA`); it creates them the same
  way `bind/entrypoint.sh` does.
- The `dashboard` Compose service now builds the image locally instead of
  trying to pull `dns-firewall` from Docker Hub on first run (cosmetic error:
  the stack started anyway once the `bind` build finished).
- The Docker image now includes the CA certificate bundle; without it every
  feed sync failed with `certificate verify failed`. Networks that intercept
  HTTPS can set `FEEDS_SKIP_TLS_VERIFY=1` to fetch feeds without TLS checks.

## [0.1.0] - 2026-12-10

### Added
- BIND 9 resolver with Response Policy Zones (RPZ): blocklist and allowlist,
  allowlist always wins, subdomains blocked with the parent.
- Flask dashboard: query count, block rate, top blocked domains, top clients,
  recent blocks; bulk paste including hosts-file format.
- Rule changes apply through `rndc reload` without restarting BIND.
- Docker Compose deployment with health checks and first-run setup.
