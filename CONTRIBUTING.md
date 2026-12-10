# Contributing

Thanks for your interest in improving DNS Firewall. Bug reports, fixes and
documentation improvements are all welcome. For larger changes, open an issue
first so we can agree on the approach before you write code.

## Development setup

You need Python 3.11+ and Docker. The dashboard runs standalone for testing;
BIND only matters when you want to test the full stack.

```bash
git clone https://github.com/S4shouraV/dns-firewall.git
cd dns-firewall
python3 -m venv .venv && . .venv/bin/activate
pip install -r requirements-dev.txt
```

Run the dashboard alone (no BIND; the header will show it as unreachable):

```bash
export DASHBOARD_PASSWORD=dev-password
export DNSFW_DATA=/tmp/dnsfw-data    # zone files are created on first use
python dashboard/app.py              # http://127.0.0.1:8080
```

Run the full stack instead with `docker compose up -d --build`.

## Checks before you open a PR

```bash
pytest                      # unit tests (must pass)
ruff check .                # linting (must be clean)
shellcheck bind/entrypoint.sh   # if you touched the shell script
```

CI runs the same three checks plus a Docker build on every pull request, so
anything green locally is green on GitHub.

## Ground rules

- Keep PRs focused: one bug fix or one feature per PR.
- Add or update tests for anything you change in `dashboard/app.py`.
  The existing tests in `tests/` show the style, including how `rndc` is
  stubbed out so no BIND instance is needed.
- Match the existing style: concise comments that explain *why*, not *what*.
- Update README.md and add a CHANGELOG.md entry under *Unreleased* for anything
  user-visible.
- Never commit `.env`, log files or real blocklists with personal data.

## Reporting bugs

Use a [bug report](https://github.com/S4shouraV/dns-firewall/issues/new?template=bug_report.yml)
and include the commit you are on, your OS/Docker versions and relevant log
output. For security issues, see SECURITY.md — please do not open a public
issue for those.
