"""Tests for the threat-feed integration (dashboard/feeds.py).

fetch_text is stubbed with canned feed bodies, so nothing touches the
network; approved domains go through the real zone-writing code against the
throwaway data directory from conftest.
"""

import base64
import ssl

import app
import feeds
import pytest

AUTH = base64.b64encode(b"admin:test-password").decode()

URLHAUS = (
    "# Title: Malicious Domains Blocklist\n"
    "# Updated: 2026-12-10T00:11:06Z\n"
    "evil.example.com\n"
    "195.133.18.44\n"                          # bare IP: normalise drops it
    "Malware.Example.Org.\n"                   # case + trailing dot
    "\n"
)
STEVENBLACK = (
    "# Title: StevenBlack\n"
    "0.0.0.0 ads.doubleclick.example\n"
    "0.0.0.0 tracker.example.net # inline comment\n"
    "127.0.0.1 banner.example.org\n"
)
ADGUARD = (
    "! Title: AdGuard DNS filter\n"
    "||adchain.example.com^\n"
    "||pixel.tracker.example^$all\n"
    "@@||ok.example.com^\n"
    "[Adblock Plus 2.0]\n"
    "plain.example\n"
)
OPENPHISH = "https://login-verify.example.net/acc\n"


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


@pytest.fixture
def state_path(tmp_path, monkeypatch):
    """Isolate feed state in a throwaway directory per test."""
    root = tmp_path / "feeds"
    monkeypatch.setattr(feeds, "STATE_DIR", str(root))
    monkeypatch.setattr(feeds, "STATE_PATH", str(root / "state.json"))
    return str(root / "state.json")


def stub_feeds(monkeypatch, **bodies):
    """fetch_text -> canned body, keyed by each feed's real URL."""
    mapping = {feeds.FEEDS[feed_id]["url"]: text for feed_id, text in bodies.items()}
    monkeypatch.setattr(feeds, "fetch_text", lambda url, **kwargs: mapping[url])


# ----------------------------------------------------------------- parsers


def test_host_from_url():
    assert feeds.host_from_url("http://EVIL.example.com.:8080/x") == "evil.example.com"
    assert feeds.host_from_url("https://sub.evil.example/x?y=1") == "sub.evil.example"
    assert feeds.host_from_url("not a url") is None


def test_parse_urls():
    assert feeds.parse_urls(OPENPHISH) == {"login-verify.example.net"}


def test_parse_hosts():
    assert feeds.parse_hosts(STEVENBLACK) == {"ads.doubleclick.example", "tracker.example.net", "banner.example.org"}
    assert feeds.parse_hosts(URLHAUS) == {"evil.example.com", "195.133.18.44", "malware.example.org"}
    assert feeds.parse_hosts("# only a comment\n") == set()


def test_parse_adblock():
    assert feeds.parse_adblock(ADGUARD) == {"adchain.example.com", "pixel.tracker.example"}
    assert feeds.parse_adblock("||path.rule.example/abc^$all\n") == {"path.rule.example"}  # URL-style rule
    assert feeds.parse_adblock("@@||ok.example.com^\n") == set()      # exceptions skipped
    assert feeds.parse_adblock("plain.example\n") == set()            # not a || rule


# ----------------------------------------------------------------- fetching


def test_ssl_verify_toggle(monkeypatch):
    """FEEDS_SKIP_TLS_VERIFY=1 opts out of TLS checks (intercepting proxies)."""
    assert feeds._ssl_context() is None
    monkeypatch.setenv("FEEDS_SKIP_TLS_VERIFY", "1")
    ctx = feeds._ssl_context()
    assert ctx.check_hostname is False and ctx.verify_mode == ssl.CERT_NONE


# -------------------------------------------------------------------- sync


def test_sync_queues_new_domains(state_path, monkeypatch):
    stub_feeds(monkeypatch, urlhaus=URLHAUS)
    result = feeds.sync_one("urlhaus", app.normalise, lambda: set())
    assert result == {"feed": "urlhaus", "ok": True, "fetched": 2, "queued": 2}
    state = feeds.load_state()
    assert set(state["pending"]) == {"evil.example.com", "malware.example.org"}
    assert state["pending"]["evil.example.com"]["sources"] == ["urlhaus"]
    card = [f for f in feeds.summary()["feeds"] if f["id"] == "urlhaus"][0]
    assert card["domains"] == 2 and card["last_sync"] and card["last_error"] is None


def test_sync_merges_sources_across_feeds(state_path, monkeypatch):
    stub_feeds(monkeypatch, urlhaus="shared.example\n", adguard="||shared.example^\n")
    feeds.sync_one("urlhaus", app.normalise, lambda: set())
    feeds.sync_one("adguard", app.normalise, lambda: set())
    assert feeds.load_state()["pending"]["shared.example"]["sources"] == ["adguard", "urlhaus"]


def test_sync_skips_blocked_approved_rejected(state_path, monkeypatch):
    stub_feeds(monkeypatch, urlhaus="a.example\nb.example\nc.example\n")
    app.write_zone("block", {"a.example"})
    feeds.save_state({"approved": {"b.example": {"sources": ["openphish"], "at": "2026-12-10T00:00:00Z"}}})
    result = feeds.sync_one("urlhaus", app.normalise, lambda: app.read_domains("block"))
    assert result["queued"] == 1
    assert set(feeds.load_state()["pending"]) == {"c.example"}
    app.write_zone("block", set())


def test_sync_error_recorded(state_path, monkeypatch):
    def boom(url, **kwargs):
        raise feeds.FeedError("HTTP 404")

    monkeypatch.setattr(feeds, "fetch_text", boom)
    result = feeds.sync_one("openphish", app.normalise, lambda: set())
    assert result["ok"] is False and "404" in result["error"]
    card = [f for f in feeds.summary()["feeds"] if f["id"] == "openphish"][0]
    assert card["last_error"] and card["last_sync"] is None


# ------------------------------------------------------- approve and reject


def test_approve_applies_to_blocklist(state_path, monkeypatch):
    monkeypatch.setattr(app, "rndc", lambda *a: (True, "reload successful"))
    feeds.save_state({"pending": {"evil.example.com": {"sources": ["urlhaus"], "first_seen": "2026-12-10T05:00:00Z"}}})
    moved, ok, _ = feeds.approve(["evil.example.com"], app.normalise, app.apply_feed_block)
    assert moved == ["evil.example.com"] and ok
    assert "evil.example.com" in app.read_domains("block")
    state = feeds.load_state()
    assert state["approved"]["evil.example.com"]["sources"] == ["urlhaus"] and not state["pending"]
    app.write_zone("block", set())


def test_approve_ignores_unknown_domains(state_path, monkeypatch):
    monkeypatch.setattr(app, "rndc", lambda *a: (True, ""))
    feeds.save_state({"pending": {"evil.example.com": {"sources": ["urlhaus"], "first_seen": "2026-12-10T05:00:00Z"}}})
    moved, ok, _ = feeds.approve(["nope.example.com", "not a domain"], app.normalise, app.apply_feed_block)
    assert moved == [] and ok
    assert app.read_domains("block") == set()


def test_reject_prevents_requeue(state_path, monkeypatch):
    stub_feeds(monkeypatch, urlhaus="bad.example\n")
    feeds.sync_one("urlhaus", app.normalise, lambda: set())
    assert feeds.reject(["bad.example"], app.normalise) == ["bad.example"]
    feeds.sync_one("urlhaus", app.normalise, lambda: set())          # same body again
    assert not feeds.load_state()["pending"]
    assert feeds.load_state()["rejected"] == ["bad.example"]


# ------------------------------------------------------------------- Flask


def test_feeds_api_requires_auth(client):
    assert client.get("/api/feeds").status_code == 401


def test_feeds_api_counts(client, headers, state_path):
    feeds.save_state({
        "pending": {"a.example": {"sources": ["urlhaus"], "first_seen": "2026-12-10T05:00:00Z"}},
        "approved": {"b.example": {"sources": ["urlhaus"], "at": "2026-12-10T05:00:00Z"},
                     "c.example": {"sources": ["adguard"], "at": "2026-12-10T05:00:00Z"}},
    })
    data = client.get("/api/feeds", headers=headers).get_json()
    assert data["pending_count"] == 1 and data["approved_count"] == 2
    assert [f["id"] for f in data["feeds"]] == ["urlhaus", "openphish", "stevenblack", "adguard"]


def test_feeds_sync_route(client, form_headers, monkeypatch):
    seen = {}
    monkeypatch.setattr(app, "_start_sync", lambda feed_id=None: seen.update(feed=feed_id))
    assert client.post("/feeds/sync", headers=form_headers,
                       data=csrf_form({"feed": "urlhaus"})).status_code == 302
    assert seen["feed"] == "urlhaus"
    client.post("/feeds/sync", headers=form_headers, data=csrf_form({}))
    assert seen["feed"] is None


def test_feeds_sync_unknown_feed_404(client, form_headers):
    assert client.post("/feeds/sync", headers=form_headers,
                       data=csrf_form({"feed": "bogus"})).status_code == 404


def test_approve_route(client, form_headers, state_path, monkeypatch):
    monkeypatch.setattr(app, "rndc", lambda *a: (True, ""))
    feeds.save_state({"pending": {"evil.example.com": {"sources": ["urlhaus"], "first_seen": "2026-12-10T05:00:00Z"}}})
    page = client.post("/feeds/approve", headers=form_headers,
                       data=csrf_form({"domains": "evil.example.com"}), follow_redirects=True).data.decode()
    assert "Approved 1 feed domain(s): blocklist reloaded." in page
    app.write_zone("block", set())


def test_approve_all_route(client, form_headers, state_path, monkeypatch):
    monkeypatch.setattr(app, "rndc", lambda *a: (True, ""))
    feeds.save_state({"pending": {
        "one.example.com": {"sources": ["urlhaus"], "first_seen": "2026-12-10T05:00:00Z"},
        "two.example.net": {"sources": ["adguard"], "first_seen": "2026-12-10T05:00:01Z"},
    }})
    client.post("/feeds/approve", headers=form_headers, data=csrf_form({"all": "1"}))
    assert app.read_domains("block") == {"one.example.com", "two.example.net"}
    assert feeds.summary()["pending_count"] == 0
    app.write_zone("block", set())


def test_reject_route(client, form_headers, state_path):
    feeds.save_state({"pending": {"bad.example.com": {"sources": ["urlhaus"], "first_seen": "2026-12-10T05:00:00Z"}}})
    page = client.post("/feeds/reject", headers=form_headers,
                       data=csrf_form({"domains": "bad.example.com"}), follow_redirects=True).data.decode()
    assert "Rejected 1 feed domain(s)" in page
    assert feeds.load_state()["rejected"] == ["bad.example.com"]


def test_pending_queue_renders(client, headers, state_path):
    feeds.save_state({"pending": {"evil.example.com": {"sources": ["urlhaus"], "first_seen": "2026-12-10T05:00:00Z"}}})
    page = client.get("/", headers=headers).data.decode()
    assert "Pending review" in page and "evil.example.com" in page and "Approve all (1)" in page


def test_blocklist_badges_render(client, headers, form_headers, state_path, monkeypatch):
    monkeypatch.setattr(app, "rndc", lambda *a: (True, ""))
    feeds.save_state({"pending": {"badge.example.com": {"sources": ["adguard", "urlhaus"],
                                                        "first_seen": "2026-12-10T05:00:00Z"}}})
    client.post("/feeds/approve", headers=form_headers, data=csrf_form({"all": "1"}))
    page = client.get("/", headers=headers).data.decode()
    assert "badge.example.com" in page
    assert '<span class="tag tag-urlhaus">URLhaus</span>' in page
    assert '<span class="tag tag-adguard">AdGuard DNS</span>' in page
    app.write_zone("block", set())


def test_index_renders_feed_cards(client, headers, state_path):
    page = client.get("/", headers=headers).data.decode()
    assert "Threat feeds" in page
    for name in ("URLhaus", "OpenPhish", "StevenBlack", "AdGuard DNS"):
        assert name in page
