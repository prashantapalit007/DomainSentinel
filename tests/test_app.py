"""Unit and integration tests for the dashboard in dashboard/app.py.

Everything runs without BIND: rndc calls are stubbed out, and log parsing
uses realistic BIND query/RPZ log lines.
"""

import base64
import os
import re
import time

import app
import pytest

AUTH = base64.b64encode(b"admin:test-password").decode()


@pytest.fixture
def client():
    return app.app.test_client()


@pytest.fixture
def headers():
    return {"Authorization": f"Basic {AUTH}"}


@pytest.fixture
def form_headers(headers):
    return {**headers, "Content-Type": "application/x-www-form-urlencoded"}


def csrf_form(data):
    return {"csrf": app.CSRF, **data}


# ---------------------------------------------------------------- validation


@pytest.mark.parametrize("raw,expected", [
    ("ads.example.com", "ads.example.com"),
    ("Ads.Example.COM.", "ads.example.com"),          # case + trailing dot
    ("0.0.0.0 tracker.example.net", "tracker.example.net"),   # hosts file
    ("127.0.0.1 tracker.example.net", "tracker.example.net"),
    ("example.com # inline comment", "example.com"),
    ("xn--e1afmkfd.example", "xn--e1afmkfd.example"),  # punycode
    ("my_host.example.com", "my_host.example.com"),    # underscore label
])
def test_normalise(raw, expected):
    assert app.normalise(raw) == expected


def test_normalise_length_limit():
    # DNS labels are capped at 63 chars; the full-name check caps at 230 chars.
    assert app.normalise("a" * 64 + ".com") is None                       # label too long
    ok = ".".join(["a" * 63, "b" * 63, "c" * 63]) + ".example.com"        # 203 chars
    assert app.normalise(ok) == ok
    assert app.normalise(".".join(["a" * 63] * 4) + ".com") is None       # 259 chars


@pytest.mark.parametrize("raw", [
    "",
    "   ",
    "# comment only",
    "localhost",                     # single label: RPZ needs a domain
    "-bad.example.com",              # leading hyphen
    "bad-.example.com",              # trailing hyphen
    "a..com",                        # empty label
    "münchen.de",                    # non-ASCII (needs punycode)
    "a" * 231 + ".com",              # too long
    "foo CNAME .",                   # zone-file injection
    "example.com:80",                # port
    "https://example.com",           # URL pasted instead of a domain
])
def test_normalise_rejects(raw):
    assert app.normalise(raw) is None


# --------------------------------------------------------------- zone files


def test_zone_roundtrip():
    domains = {"ads.example.com", "tracker.example.net"}
    app.write_zone("block", domains)
    assert app.read_domains("block") == domains
    with open(app.zone_path("block")) as fh:
        content = fh.read()
    assert "ads.example.com CNAME ." in content
    assert "*.ads.example.com CNAME ." in content  # subdomains covered


def test_zone_allow_action():
    app.write_zone("allow", {"ok.example.com"})
    with open(app.zone_path("allow")) as fh:
        content = fh.read()
    assert "ok.example.com CNAME rpz-passthru." in content
    app.write_zone("allow", set())  # leave it empty for the other tests


def test_zone_serial_increases():
    app.write_zone("block", set())
    first = int(re.search(r"SOA \S+ \S+ (\d+)", open(app.zone_path("block")).read()).group(1))
    time.sleep(1.1)  # the serial is a timestamp: a same-second rewrite stays flat
    app.write_zone("block", {"ads.example.com"})
    second = int(re.search(r"SOA \S+ \S+ (\d+)", open(app.zone_path("block")).read()).group(1))
    assert second >= first + 1
    app.write_zone("block", set())


# ------------------------------------------------------------- log parsing

QUERY = ("10-Dec-2026 04:16:23.123 queries: info: client @0x7f8b2c0d3e40 "
         "192.168.1.50#53344 (github.com): query: github.com IN A +E(0)K (127.0.0.1)")
BLOCK = ("10-Dec-2026 04:16:24.456 rpz: info: client @0x7f8b2c0d3e40 "
         "192.168.1.50#53345 (ads.example.com): rpz QNAME NXDOMAIN rewrite "
         "ads.example.com/QNAME/IN")


def test_query_line_parsed():
    assert app.QUERY_RE.match(QUERY).groups() == (
        "10-Dec-2026 04:16:23.123", "192.168.1.50", "github.com", "A")


def test_block_line_parsed():
    assert app.BLOCK_RE.match(BLOCK).groups() == (
        "10-Dec-2026 04:16:24.456", "192.168.1.50", "ads.example.com", "QNAME")


def test_unrelated_lines_ignored():
    assert not app.QUERY_RE.match("10-Dec-2026 04:16:23.123 config: info: up")
    assert not app.BLOCK_RE.match(QUERY)


# ------------------------------------------------------------------- stats


def write_log(lines):
    with open(app.LOG_FILE, "w") as fh:
        fh.write("\n".join(lines) + "\n")


def test_read_stats_empty():
    write_log([])
    stats = app.read_stats()
    assert stats["total"] == 0 and stats["blocked"] == 0
    assert stats["percent"] == 0 and stats["clients"] == 0
    assert stats["top_blocked"] == [] and stats["recent"] == []


def test_read_stats_missing_file(tmp_path, monkeypatch):
    monkeypatch.setattr(app, "LOG_FILE", str(tmp_path / "nope.log"))
    assert app.read_stats()["total"] == 0


def test_read_stats_counts():
    write_log([QUERY, QUERY.replace("#53344", "#53350"),
               QUERY.replace("192.168.1.50", "192.168.1.99"),
               BLOCK, BLOCK.replace("04:16:24", "04:16:30")])
    stats = app.read_stats()
    assert stats["total"] == 3
    assert stats["blocked"] == 2
    assert stats["percent"] == 66.7
    assert stats["clients"] == 2
    assert stats["top_blocked"] == [("ads.example.com", 2)]
    assert stats["top_clients"][0] == ("192.168.1.50", 2)
    # "recent" is newest first: the second block line (04:16:30) comes first.
    assert stats["recent"][0][0] == "10-Dec-2026 04:16:30.456"


# ------------------------------------------------------------------- Flask


def test_requires_auth(client):
    response = client.get("/")
    assert response.status_code == 401
    assert "WWW-Authenticate" in response.headers


def test_rejects_wrong_password(client):
    bad = base64.b64encode(b"admin:wrong").decode()
    assert client.get("/", headers={"Authorization": f"Basic {bad}"}).status_code == 401


def test_index_renders(client, headers):
    response = client.get("/", headers=headers)
    assert response.status_code == 200
    assert b"DNS Firewall" in response.data
    # The live-refresh markup the JS depends on.
    assert b'data-stat="queries"' in response.data
    assert b'data-live="top-blocked"' in response.data
    assert b"/api/stats" in response.data


def test_stats_api_requires_auth(client):
    assert client.get("/api/stats").status_code == 401


def test_stats_api_returns_json(client, headers):
    write_log([QUERY, BLOCK])
    response = client.get("/api/stats", headers=headers)
    assert response.status_code == 200
    assert response.content_type.startswith("application/json")
    data = response.get_json()
    assert data["total"] == 1 and data["blocked"] == 1
    assert data["top_blocked"] == [["ads.example.com", 1]]  # JSON turns tuples into arrays


def test_fresh_data_dir_self_heals(client, headers, tmp_path, monkeypatch):
    """A data dir without zone files must not 500 the dashboard (smoke-test finding)."""
    monkeypatch.setattr(app, "zone_path", lambda kind: f"{tmp_path}/zones/db.rpz.{kind}")
    response = client.get("/", headers=headers)
    assert response.status_code == 200
    assert os.path.isfile(f"{tmp_path}/zones/db.rpz.block")


def test_add_rule(client, headers, form_headers, monkeypatch):
    monkeypatch.setattr(app, "rndc", lambda *a: (True, "reload successful"))
    response = client.post("/rules/block/add", headers=form_headers,
                           data=csrf_form({"domains": "ads.example.com"}))
    assert response.status_code == 302
    assert app.read_domains("block") == {"ads.example.com"}
    page = client.get("/", headers=headers).data.decode()
    assert "blocklist updated: 1 domains." in page
    app.write_zone("block", set())  # don't leak into the next tests


def test_add_rule_reload_failure_reported(client, headers, form_headers, monkeypatch):
    monkeypatch.setattr(app, "rndc", lambda *a: (False, "rndc: connection refused"))
    response = client.post("/rules/allow/add", headers=form_headers,
                           data=csrf_form({"domains": "ok.example.com"}))
    assert response.status_code == 302
    assert app.read_domains("allow") == {"ok.example.com"}
    page = client.get("/", headers=headers).data.decode()
    assert "Saved, but BIND did not reload: rndc: connection refused" in page
    app.write_zone("allow", set())


def test_add_rule_skips_invalid_lines(client, headers, form_headers, monkeypatch):
    monkeypatch.setattr(app, "rndc", lambda *a: (True, ""))
    payload = "good.example.com\nfoo CNAME .\nhttps://nope\n"
    client.post("/rules/block/add", headers=form_headers, data=csrf_form({"domains": payload}))
    assert app.read_domains("block") == {"good.example.com"}
    page = client.get("/", headers=headers).data.decode()
    assert "2 invalid line(s) skipped." in page
    app.write_zone("block", set())


def test_remove_rule(client, form_headers, monkeypatch):
    monkeypatch.setattr(app, "rndc", lambda *a: (True, ""))
    app.write_zone("block", {"ads.example.com"})
    client.post("/rules/block/remove", headers=form_headers,
                data=csrf_form({"domains": "ads.example.com"}))
    assert app.read_domains("block") == set()


def test_missing_csrf_rejected(client, form_headers):
    response = client.post("/rules/block/add", headers=form_headers,
                           data={"domains": "ads.example.com"})
    assert response.status_code == 400


def test_unknown_rule_route_404(client, form_headers):
    response = client.post("/rules/bogus/add", headers=form_headers,
                           data=csrf_form({"domains": "ads.example.com"}))
    assert response.status_code == 404


def test_bulk_add_counts_domains(client, form_headers, monkeypatch):
    """The success message counts unique valid domains, not lines."""
    monkeypatch.setattr(app, "rndc", lambda *a: (True, ""))
    payload = "one.example.com\ntwo.example.net\none.example.com"
    client.post("/rules/block/add", headers=form_headers, data=csrf_form({"domains": payload}))
    assert app.read_domains("block") == {"one.example.com", "two.example.net"}
    app.write_zone("block", set())
