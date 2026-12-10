"""Test environment: point the dashboard at a throwaway data directory.

Runs before any test module is imported, because dashboard/app.py reads its
environment and raises SystemExit without DASHBOARD_PASSWORD.
"""

import os
import tempfile

DATA = tempfile.mkdtemp(prefix="dnsfw-test-")
os.environ["DNSFW_DATA"] = DATA
os.environ["DASHBOARD_PASSWORD"] = "test-password"
# Tests must not spawn the background feed-sync thread (it fetches real URLs).
os.environ.setdefault("FEEDS_ENABLED", "0")

# Same first-run setup as bind/entrypoint.sh: data dirs and empty RPZ zones.
for sub in ("keys", "zones", "logs"):
    os.makedirs(os.path.join(DATA, sub), exist_ok=True)
for zone in ("allow", "block"):
    path = os.path.join(DATA, "zones", f"db.rpz.{zone}")
    if not os.path.isfile(path):
        with open(path, "w") as fh:
            fh.write("$TTL 60\n@ IN SOA localhost. admin.localhost. 1 3600 600 86400 60\n@ IN NS localhost.\n")
