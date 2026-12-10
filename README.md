# DNS Firewall (BIND 9 + RPZ)

A DNS-level firewall: BIND 9 answers `NXDOMAIN` for blocked domains using
Response Policy Zones (RPZ), and a small Flask dashboard manages the rules.

![CI](https://github.com/S4shouraV/dns-firewall/actions/workflows/ci.yml/badge.svg)
![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)
![Python](https://img.shields.io/badge/Python-3.11%2B-green.svg)
![Platform](https://img.shields.io/badge/Platform-Docker-blue.svg)

![Dashboard with test data](docs/dashboard.png)

## Features
- Block a domain and all its subdomains
- Allowlist that always overrides the blocklist
- Threat-intel feeds (URLhaus, OpenPhish, StevenBlack, AdGuard DNS) fetched
  hourly into a review queue — approve individually or in bulk
- Bulk paste, including hosts-file format, with client-side list filters
- Dashboard: query count, block rate, top blocked domains, top clients,
  recent blocks — auto-refreshed live every 10 s (pausable)
- Rule changes apply without restarting BIND

## Architecture
```
client --DNS--> BIND 9 --RPZ match?--> yes: NXDOMAIN
                   |                    no: forward to 1.1.1.1 / 9.9.9.9
                   +--> query + RPZ log --> dashboard --rndc reload--> BIND 9
```

## Contents
- [Quick start](#quick-start)
- [Threat feeds](#threat-feeds)
- [Using it on your network](#using-it-on-your-network)
- [Troubleshooting](#troubleshooting)
- [How it works](#how-it-works)
- [Security notes](#security-notes)
- [Development](#development)
- [Roadmap](#roadmap)
- [Contributing](#contributing)
- [License](#license)

## Quick start
Needs Docker with Compose.

```bash
cp .env.example .env        # then set DASHBOARD_PASSWORD
docker compose up -d --build
```

Open http://127.0.0.1:8080 and log in as `admin`.

Add `ads.example.com` to the blocklist, then test:

```bash
dig @127.0.0.1 ads.example.com     # status: NXDOMAIN
dig @127.0.0.1 github.com          # resolves normally
```

On Windows use `nslookup ads.example.com 127.0.0.1`.

## Threat feeds
Four public blocklists are fetched in the background every hour (interval set
by `FEED_REFRESH_MINUTES` in `.env`; `FEEDS_ENABLED=0` disables it):

| Feed | Covers |
|---|---|
| [URLhaus](https://gitlab.com/malware-filter/urlhaus-filter) | Malware distribution domains (abuse.ch mirror) |
| [OpenPhish](https://openphish.com/) | Active phishing domains |
| [StevenBlack hosts](https://github.com/StevenBlack/hosts) | Ads, trackers and malware |
| [AdGuard DNS filter](https://github.com/AdguardTeam/AdGuardSDNSFilter) | Ad and tracking domains |

Feed domains never block on their own: they wait in **Pending review** on the
dashboard, where you approve or reject them one by one — or in bulk with
**Approve all**. Approved domains join the blocklist with a badge showing the
feed they came from, and rejected domains are remembered so future syncs do
not re-queue them. The first sync queues the entire feed baseline (roughly
200k domains), so most people bulk-approve once and then only review the small
trickle of genuinely new threats. Each feed card also has a **Sync now**
button for an out-of-band refresh.

## Using it on your network
Set `DNS_BIND` in `.env` to the host's LAN IP, then hand that IP out as the DNS
server through DHCP.

## Troubleshooting
- **Port 53 already in use.** Most likely `systemd-resolved` or `dnsmasq` is
  listening. For `systemd-resolved`, edit `/etc/systemd/resolved.conf`, set
  `DNSStubListener=no`, restart it, and point `/etc/resolv.conf` at
  `127.0.0.53` or your upstream. For `dnsmasq`, stop it or free port 53.
  Verify with `ss -lunp | grep :53`.
- **Dashboard unreachable.** It binds to `127.0.0.1:8080` on the host by
  default. Reach it over an SSH tunnel (`ssh -L 8080:127.0.0.1:8080 host`) or
  change the port mapping in `docker-compose.yml`.
- **Client IPs show as the Docker gateway (172.x).** Depending on your Docker
  setup, the bridge NAT hides real client IPs. Use `network_mode: host` on the
  bind service or run on a native Linux host if you need real client IPs.
- **Queries seem blocked but resolve anyway.** The client may be using
  hard-coded DNS, DoH or its own cache — see the last bullet in
  [Security notes](#security-notes).
- **Rule saved but the list looks stale.** Check `docker compose logs bind`
  for `rndc reload` errors, and make sure the zone files under the `data`
  volume are writable by the `bind` user.
- **Nothing appears in the dashboard.** Statistics come from the last 5 MB of
  the current log file. Generate traffic, refresh the page, and check that
  `/var/lib/dnsfw/logs/dns.log` grows inside the container.
- **A feed card shows "last sync failed".** Usually the feed site is down or
  a proxy blocks it — the error is shown on the card and the next hourly
  attempt retries automatically. A failing feed never blocks anything; it
  only means no new review items that hour.
- **Feeds fail with "certificate verify failed".** The image ships the CA
  bundle (`ca-certificates`), so this points at a proxy or firewall on your
  network intercepting HTTPS. Trust the proxy's root CA system-wide, or set
  `FEEDS_SKIP_TLS_VERIFY=1` in `.env` and run `docker compose up -d` to fetch
  feeds without TLS verification (the dashboard still requires your password).

## How it works
| Path | Purpose |
|---|---|
| `bind/named.conf` | Resolver, RPZ policy and logging |
| `bind/entrypoint.sh` | First-run setup (rndc key, empty policy zones) |
| `dashboard/app.py` | Dashboard and rule management |
| `dashboard/feeds.py` | Threat-feed fetching and the review queue |
| `docker-compose.yml` | Runs both services |

- **Policy zones.** Each list is a tiny RPZ zone file that BIND loads. Block
  entries rewrite matching names to `NXDOMAIN`; allow entries use
  `rpz-passthru`. BIND evaluates the zones in order, so `rpz.allow` (first)
  overrides `rpz.block`. Every domain also gets a `*.` wildcard, so all
  subdomains are covered.
- **Validation.** Every pasted line is strictly validated before it can enter
  a zone file, so plain text, hosts-file entries and comments can be pasted
  safely and zone-file injection is impossible.
- **Reload, not restart.** After a rule change the dashboard writes the zone
  file atomically and runs `rndc reload` — new rules are live in about a
  second, with no interruption.
- **Statistics.** BIND logs queries and RPZ rewrites to a rotating file; the
  dashboard parses the most recent 5 MB on every page load.

## Security notes
- Never expose port 53 to the internet. Firewall it to your own subnets. BIND
  here only accepts queries from RFC 1918 networks (`trusted` ACL in
  `named.conf`), but do not rely on that alone.
- The dashboard listens on localhost only and uses basic auth. Reach it over an
  SSH tunnel, or put it behind a TLS reverse proxy.
- Depending on your Docker setup, client IPs may show as the Docker gateway.
  Use host networking or a native Linux host if you need real client IPs.
- DNS filtering can be bypassed with hard-coded IPs, another resolver or DoH.
  Block outbound 53/853 and known DoH endpoints at the network firewall.

For reporting vulnerabilities, see [SECURITY.md](SECURITY.md).

## Development
Python 3.11+ is enough for the tests; no BIND or Docker needed.

```bash
pip install -r requirements-dev.txt
pytest                     # unit tests
ruff check .               # lint
```

Every push and pull request runs the same checks plus a Docker build in CI
(`.github/workflows/ci.yml`). See [CONTRIBUTING.md](CONTRIBUTING.md) for the
full setup, including running the dashboard standalone.

## Roadmap
Things that may land next (see the open issues and the
[CHANGELOG](CHANGELOG.md)):
- Query statistics over time instead of the recent log window
- Sinkhole page for blocked domains instead of plain `NXDOMAIN`
- Optional SIEM/syslog forwarding

## Contributing
Bug reports and pull requests are welcome — read
[CONTRIBUTING.md](CONTRIBUTING.md) first. Please use the issue templates and
keep security issues private per [SECURITY.md](SECURITY.md).

## License
[MIT](LICENSE) © 2026 S4shouraV
