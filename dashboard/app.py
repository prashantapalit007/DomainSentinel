"""Small dashboard for a BIND 9 RPZ DNS firewall."""
import hashlib
import hmac
import os
import re
import secrets
import subprocess
import threading
import time
from collections import Counter

import feeds
from flask import Flask, Response, abort, flash, jsonify, redirect, render_template, request, url_for

DATA = os.environ.get("DNSFW_DATA", "/var/lib/dnsfw")
LOG_FILE = f"{DATA}/logs/dns.log"
RNDC_KEY = f"{DATA}/keys/rndc.key"
RNDC_SERVER = os.environ.get("RNDC_SERVER", "127.0.0.1")
RNDC_PORT = os.environ.get("RNDC_PORT", "953")
PASSWORD = os.environ.get("DASHBOARD_PASSWORD", "")
if not PASSWORD:
    raise SystemExit("DASHBOARD_PASSWORD is not set")

app = Flask(__name__)
app.secret_key = secrets.token_bytes(32)
app.config["MAX_CONTENT_LENGTH"] = 2 * 1024 * 1024
CSRF = hmac.new(app.secret_key, b"csrf", hashlib.sha256).hexdigest()
LOCK = threading.Lock()

# Strict validation: anything else could inject records into the zone file.
LABEL = r"(?!-)[a-z0-9_-]{1,63}(?<!-)"
DOMAIN_RE = re.compile(rf"^(?:{LABEL}\.)+[a-z][a-z0-9-]{{0,61}}[a-z0-9]$")
ACTIONS = {"block": ".", "allow": "rpz-passthru."}

FEED_NAMES = {feed_id: meta["name"] for feed_id, meta in feeds.FEEDS.items()}

QUERY_RE = re.compile(r"^(\S+ \S+) queries: .*? ([0-9a-fA-F.:]+)#\d+ \(.*?\): query: (\S+) IN (\S+)")
BLOCK_RE = re.compile(r"^(\S+ \S+) rpz: .*? ([0-9a-fA-F.:]+)#\d+ \(.*?\): rpz QNAME NXDOMAIN rewrite (\S+?)/(\w+)/IN")


def zone_path(kind):
    return f"{DATA}/zones/db.rpz.{kind}"


EMPTY_ZONE = "$TTL 60\n@ IN SOA localhost. admin.localhost. 1 3600 600 86400 60\n@ IN NS localhost.\n"


def ensure_zone(kind):
    """First-run fallback (mirrors bind/entrypoint.sh) so a fresh data dir never 500s."""
    path = zone_path(kind)
    if not os.path.exists(path):
        os.makedirs(os.path.dirname(path), exist_ok=True)
        try:
            with open(path, "x") as fh:
                fh.write(EMPTY_ZONE)
        except FileExistsError:  # BIND's entrypoint created it first
            pass


def normalise(raw):
    """Return a clean domain, or None. Accepts 'domain' or hosts-file lines."""
    parts = raw.split("#", 1)[0].split()
    if not parts:
        return None
    if len(parts) > 1 and parts[0] in ("0.0.0.0", "127.0.0.1"):
        parts = parts[1:]
    name = parts[0].lower().rstrip(".")
    return name if len(name) <= 230 and DOMAIN_RE.match(name) else None


def read_domains(kind):
    ensure_zone(kind)
    domains = set()
    with open(zone_path(kind)) as fh:
        for line in fh:
            fields = line.split()
            if len(fields) == 3 and fields[1] == "CNAME" and not fields[0].startswith("*."):
                domains.add(fields[0])
    return domains


def write_zone(kind, domains):
    ensure_zone(kind)
    with open(zone_path(kind)) as fh:
        old = re.search(r"SOA \S+ \S+ (\d+)", fh.read())
    serial = max(int(time.time()), int(old.group(1)) + 1 if old else 1)
    lines = ["$TTL 60", f"@ IN SOA localhost. admin.localhost. {serial} 3600 600 86400 60", "@ IN NS localhost."]
    for name in sorted(domains):
        # The domain itself and every subdomain.
        lines += [f"{name} CNAME {ACTIONS[kind]}", f"*.{name} CNAME {ACTIONS[kind]}"]
    tmp = zone_path(kind) + ".tmp"
    with open(tmp, "w") as fh:
        fh.write("\n".join(lines) + "\n")
    os.replace(tmp, zone_path(kind))


def rndc(*args):
    cmd = ["rndc", "-s", RNDC_SERVER, "-p", RNDC_PORT, "-k", RNDC_KEY, *args]
    try:
        result = subprocess.run(cmd, capture_output=True, text=True, timeout=10)
    except (OSError, subprocess.TimeoutExpired) as exc:
        return False, str(exc)
    return result.returncode == 0, (result.stderr or result.stdout).strip()


def apply_feed_block(domains):
    """Feed-approved domains go through the same zone write + rndc reload path."""
    with LOCK:
        current = read_domains("block")
        write_zone("block", current | set(domains))
        ok, message = rndc("reload", "rpz.block")
    return ok, message


def _start_sync(feed_id=None):
    """Run a feed sync in the background; refresh the page for the result."""
    threading.Thread(target=feeds.sync_all, daemon=True,
                     args=(normalise, lambda: read_domains("block")),
                     kwargs={"only": feed_id}).start()


def read_stats(max_bytes=5_000_000):
    queries, blocks = [], []
    try:
        with open(LOG_FILE, "rb") as fh:
            fh.seek(max(0, os.path.getsize(LOG_FILE) - max_bytes))
            for line in fh.read().decode("utf-8", "replace").splitlines():
                if m := QUERY_RE.match(line):
                    queries.append(m.groups())
                elif m := BLOCK_RE.match(line):
                    blocks.append(m.groups())
    except FileNotFoundError:
        pass
    return {
        "total": len(queries),
        "blocked": len(blocks),
        "percent": round(100 * len(blocks) / len(queries), 1) if queries else 0,
        "clients": len({q[1] for q in queries}),
        "top_blocked": Counter(b[2] for b in blocks).most_common(8),
        "top_clients": Counter(q[1] for q in queries).most_common(8),
        "recent": blocks[::-1][:20],
    }


@app.before_request
def require_login():
    auth = request.authorization
    if not (auth and auth.username == "admin"
            and hmac.compare_digest((auth.password or "").encode(), PASSWORD.encode())):
        return Response("Login required", 401, {"WWW-Authenticate": 'Basic realm="DNS Firewall"'})
    if request.method == "POST" and not hmac.compare_digest(request.form.get("csrf", "").encode(), CSRF.encode()):
        abort(400, "Bad CSRF token, reload the page")


@app.get("/")
def index():
    ok, _ = rndc("status")
    blocklist = sorted(read_domains("block"))
    approved = feeds.approved_sources()
    info = feeds.summary()
    return render_template(
        "index.html", stats=read_stats(), up=ok, csrf=CSRF,
        lists={k: sorted(read_domains(k)) for k in ACTIONS},
        feeds=info["feeds"], pending=feeds.pending_entries()[:300], pending_count=info["pending_count"],
        approved_count=info["approved_count"], rejected_count=info["rejected_count"],
        badges={d: approved.get(d, []) for d in blocklist[:200]}, feed_names=FEED_NAMES,
    )


@app.get("/api/stats")
def stats_api():
    """Live statistics for the dashboard's auto-refresh."""
    return jsonify(read_stats())


@app.post("/rules/<kind>/<op>")
def rules(kind, op):
    if kind not in ACTIONS or op not in ("add", "remove"):
        abort(404)
    lines = request.form.get("domains", "").splitlines()
    wanted = {d for d in map(normalise, lines) if d}
    skipped = sum(1 for line in lines if line.split("#", 1)[0].strip() and not normalise(line))
    if wanted:
        with LOCK:
            current = read_domains(kind)
            updated = current | wanted if op == "add" else current - wanted
            write_zone(kind, updated)
            ok, message = rndc("reload", f"rpz.{kind}")
        if ok:
            flash(f"{kind}list updated: {len(updated)} domains.")
        else:
            flash(f"Saved, but BIND did not reload: {message}")
    if skipped or not wanted:
        flash(f"{skipped} invalid line(s) skipped." if skipped else "Enter at least one domain.")
    return redirect(url_for("index"))


@app.get("/api/feeds")
def feeds_api():
    """Feed status for the dashboard's auto-refresh."""
    return jsonify(feeds.summary())


@app.post("/feeds/sync")
def feeds_sync():
    feed_id = request.form.get("feed", "all")
    if feed_id != "all" and feed_id not in feeds.FEEDS:
        abort(404)
    _start_sync(None if feed_id == "all" else feed_id)
    flash("Feed sync started — give it a minute, then refresh the page.")
    return redirect(url_for("index"))


def _feed_selection():
    """Bulk buttons post all=1; per-row forms post one hidden domain each."""
    if request.form.get("all"):
        return [domain for domain, _ in feeds.pending_entries()]
    return request.form.getlist("domains")


@app.post("/feeds/approve")
def feeds_approve():
    moved, ok, message = feeds.approve(_feed_selection(), normalise, apply_feed_block)
    if moved:
        flash(f"Approved {len(moved)} feed domain(s): "
              + ("blocklist reloaded." if ok else f"saved, but BIND did not reload: {message}"))
    else:
        flash("No pending feed domains matched.")
    return redirect(url_for("index"))


@app.post("/feeds/reject")
def feeds_reject():
    removed = feeds.reject(_feed_selection(), normalise)
    if removed:
        flash(f"Rejected {len(removed)} feed domain(s) — future syncs will not re-queue them.")
    else:
        flash("No pending feed domains matched.")
    return redirect(url_for("index"))


if os.environ.get("FEEDS_ENABLED", "1") != "0":
    # Hourly threat-feed sync; new domains wait in the review queue.
    feeds.start_scheduler(normalise, apply_feed_block, lambda: read_domains("block"))


if __name__ == "__main__":
    # Development only; deployment runs gunicorn (see docker-compose.yml).
    app.run(host="127.0.0.1", port=8080)
