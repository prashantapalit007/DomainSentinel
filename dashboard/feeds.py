"""Threat-intel feeds: fetch public blocklists, queue new domains for review.

Runs as a daemon thread inside the dashboard process (gunicorn -w 1). New
domains never touch the blocklist on their own: they land in a pending
queue that the dashboard reviews — per domain or in bulk — and approving
goes through the same zone write + rndc reload path as manual rules.
"""
import json
import os
import re
import ssl
import threading
import time
import urllib.request
from urllib.parse import urlparse

DATA = os.environ.get("DNSFW_DATA", "/var/lib/dnsfw")
STATE_DIR = f"{DATA}/feeds"
STATE_PATH = f"{STATE_DIR}/state.json"

STATE_LOCK = threading.RLock()
_started = False

FETCH_TIMEOUT = 60
MAX_BYTES = 30_000_000
MAX_DOMAINS = 500_000
USER_AGENT = "dns-firewall/0.2 (+https://github.com/S4shouraV/dns-firewall)"

FEEDS = {
    "urlhaus": {"name": "URLhaus", "format": "hosts",
                "url": "https://malware-filter.gitlab.io/malware-filter/urlhaus-filter-domains.txt",
                "desc": "Malware distribution domains (abuse.ch URLhaus mirror)"},
    "openphish": {"name": "OpenPhish", "format": "urls",
                  "url": "https://openphish.com/feed.txt",
                  "desc": "Active phishing sites"},
    "stevenblack": {"name": "StevenBlack", "format": "hosts",
                    "url": "https://raw.githubusercontent.com/StevenBlack/hosts/master/hosts",
                    "desc": "Ads, trackers and malware (unified hosts)"},
    "adguard": {"name": "AdGuard DNS", "format": "adblock",
                "url": "https://adguardteam.github.io/AdGuardSDNSFilter/Filters/filter.txt",
                "desc": "Ad and tracking domains (AdGuard DNS filter)"},
}


class FeedError(Exception):
    """A feed could not be downloaded or parsed."""


# ------------------------------------------------------------------ parsing

def host_from_url(raw):
    try:
        host = urlparse(raw.strip()).hostname
    except ValueError:
        return None
    return host.lower().rstrip(".") if host else None


def parse_urls(text):
    """Plain lists of URLs (URLhaus, OpenPhish): keep the host of each."""
    out = set()
    for line in text.splitlines():
        line = line.strip()
        if line and "://" in line and (host := host_from_url(line)):
            out.add(host)
    return out


def parse_hosts(text):
    """Hosts-file format (StevenBlack): '0.0.0.0 domain' and comments."""
    out = set()
    for line in text.splitlines():
        name = line.split("#", 1)[0].strip()
        if not name:
            continue
        parts = name.split()
        if parts and parts[0] in ("0.0.0.0", "127.0.0.1", "::1"):
            parts = parts[1:]
        if parts:
            out.add(parts[0].lower().rstrip("."))
    return out


ADBLOCK_RE = re.compile(r"^\|\|([a-z0-9._-]+)")


def parse_adblock(text):
    """Adblock syntax (AdGuard DNS filter): keep the host of every '||' rule."""
    out = set()
    for line in text.splitlines():
        line = line.strip()
        if not line or line.startswith(("!", "[", "@@")):
            continue
        if m := ADBLOCK_RE.match(line):
            out.add(m.group(1).lower().rstrip("."))
    return out


PARSERS = {"urls": parse_urls, "hosts": parse_hosts, "adblock": parse_adblock}


# ------------------------------------------------------------------- state

def _now():
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())


def load_state():
    try:
        with open(STATE_PATH) as fh:
            state = json.load(fh)
    except (FileNotFoundError, ValueError):
        state = {}
    state.setdefault("feeds", {})
    state.setdefault("pending", {})
    state.setdefault("approved", {})
    state.setdefault("rejected", [])
    return state


def save_state(state):
    os.makedirs(STATE_DIR, exist_ok=True)
    tmp = STATE_PATH + ".tmp"
    with open(tmp, "w") as fh:
        json.dump(state, fh, sort_keys=True)
    os.replace(tmp, STATE_PATH)


def reset_state_for_tests(path):
    """Point the module at a throwaway state file (test isolation)."""
    global STATE_DIR, STATE_PATH
    STATE_DIR, STATE_PATH = os.path.dirname(path), path


# ----------------------------------------------------------------- fetching

def _ssl_context():
    """Verified TLS by default; FEEDS_SKIP_TLS_VERIFY=1 for intercepting proxies."""
    if os.environ.get("FEEDS_SKIP_TLS_VERIFY", "").lower() in ("1", "true", "yes"):
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        return ctx
    return None  # urllib's default context: certificate verification on


def fetch_text(url, timeout=FETCH_TIMEOUT, max_bytes=MAX_BYTES):
    req = urllib.request.Request(url, headers={"User-Agent": USER_AGENT, "Accept": "text/plain, */*"})
    try:
        with urllib.request.urlopen(req, timeout=timeout, context=_ssl_context()) as resp:
            data = resp.read(max_bytes + 1)
    except Exception as exc:
        raise FeedError(f"{type(exc).__name__}: {exc}") from exc
    if len(data) > max_bytes:
        raise FeedError("response too large")
    return data.decode("utf-8", "replace")


# -------------------------------------------------------------------- sync

def sync_one(feed_id, normalise, blocklist):
    """Fetch one feed; queue its new domains as pending. Returns a summary."""
    if feed_id not in FEEDS:
        raise KeyError(feed_id)
    meta = FEEDS[feed_id]
    started = time.monotonic()
    with STATE_LOCK:
        state = load_state()
        try:
            raw = PARSERS[meta["format"]](fetch_text(meta["url"]))
            candidates = {d for d in (normalise(host) for host in raw) if d}
            if len(candidates) > MAX_DOMAINS:
                raise FeedError("feed too large")
        except FeedError as exc:
            info = state["feeds"].get(feed_id, {})
            info.update(last_attempt=_now(), last_error=str(exc)[:200])
            state["feeds"][feed_id] = info
            save_state(state)
            return {"feed": feed_id, "ok": False, "error": str(exc)[:200]}
        already = set(state["pending"]) | set(state["approved"]) | set(state["rejected"]) | set(blocklist())
        now = _now()
        queued = candidates - already
        for domain in sorted(queued):
            state["pending"].setdefault(domain, {"sources": [feed_id], "first_seen": now})
        for domain in candidates & set(state["pending"]):
            entry = state["pending"][domain]
            if feed_id not in entry["sources"]:
                entry["sources"] = sorted(entry["sources"] + [feed_id])
        state["feeds"][feed_id] = {
            "last_sync": now, "last_error": None, "last_attempt": now,
            "domains": len(candidates), "queued": len(queued), "seconds": round(time.monotonic() - started, 1),
        }
        save_state(state)
    return {"feed": feed_id, "ok": True, "fetched": len(candidates), "queued": len(queued)}


def sync_all(normalise, blocklist, only=None):
    """Sync every feed (or just `only`); one failing feed never stops the rest."""
    results = []
    for feed_id in FEEDS:
        if only and feed_id != only:
            continue
        try:
            results.append(sync_one(feed_id, normalise, blocklist))
        except Exception as exc:  # defensive: the scheduler thread must survive
            results.append({"feed": feed_id, "ok": False, "error": f"{type(exc).__name__}: {exc}"})
    return results


# --------------------------------------------------------------- decisions

def approve(domains, normalise, apply_block):
    """Move pending domains to approved and hand them to the blocklist writer."""
    moved = []
    with STATE_LOCK:
        state = load_state()
        clean = {d for d in (normalise(raw) for raw in domains) if d}
        moved = sorted(clean & set(state["pending"]))
        if moved:
            now = _now()
            for domain in moved:
                entry = state["pending"].pop(domain)
                state["approved"][domain] = {"sources": entry["sources"], "at": now}
            save_state(state)
    ok, message = (True, "") if not moved else apply_block(moved)
    return moved, ok, message


def reject(domains, normalise):
    """Drop pending domains and remember them so future syncs re-queue nothing."""
    removed = []
    with STATE_LOCK:
        state = load_state()
        clean = {d for d in (normalise(raw) for raw in domains) if d}
        removed = sorted(clean & set(state["pending"]))
        if removed:
            for domain in removed:
                state["pending"].pop(domain)
            state["rejected"] = sorted(set(state["rejected"]) | set(removed))
            save_state(state)
    return removed


# -------------------------------------------------------------------- views

def summary():
    """Per-feed status and queue counts for the dashboard and /api/feeds."""
    with STATE_LOCK:
        state = load_state()
    feeds_view = []
    for feed_id, meta in FEEDS.items():
        info = state["feeds"].get(feed_id, {})
        feeds_view.append({
            "id": feed_id, "name": meta["name"], "desc": meta["desc"],
            "last_sync": info.get("last_sync"), "last_error": info.get("last_error"),
            "domains": info.get("domains", 0), "queued": info.get("queued", 0),
        })
    return {"feeds": feeds_view, "pending_count": len(state["pending"]),
            "approved_count": len(state["approved"]), "rejected_count": len(state["rejected"])}


def pending_entries():
    """Newest first, for the review table."""
    with STATE_LOCK:
        state = load_state()
    return sorted(state["pending"].items(), key=lambda kv: (kv[1]["first_seen"], kv[0]), reverse=True)


def approved_sources():
    """domain -> source ids, for the blocklist badges."""
    with STATE_LOCK:
        state = load_state()
    return {domain: entry["sources"] for domain, entry in state["approved"].items()}


# ---------------------------------------------------------------- scheduler

def start_scheduler(normalise, apply_block, blocklist, interval_minutes=None):
    """Fetch feeds shortly after boot, then every FEED_REFRESH_MINUTES."""
    global _started
    if _started:
        return
    _started = True
    minutes = max(int(interval_minutes or os.environ.get("FEED_REFRESH_MINUTES", "60")), 5)

    def loop():
        time.sleep(20)  # let BIND and the dashboard settle first
        while True:
            try:
                sync_all(normalise, blocklist)
            except Exception:  # recorded per-feed in state; never kill the thread
                pass
            time.sleep(minutes * 60)

    threading.Thread(target=loop, name="feed-sync", daemon=True).start()
