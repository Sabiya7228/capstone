"""
tests/check_lan.py - checks the network protections added for the multi-computer demo.

    python tests/check_lan.py

Pretends requests come from another computer (192.168.1.50) and from the SOC computer itself,
against a TEMPORARY database. Prints PASS / FAIL per check.
"""
import os
import sys
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

import config  # noqa: E402

config.DB_PATH = os.path.join(tempfile.mkdtemp(prefix="soc_lan_"), "lan.db")

from flask import Flask  # noqa: E402

from api import api  # noqa: E402
from db.database import init_db  # noqa: E402

init_db()
app = Flask(__name__)
app.register_blueprint(api)
c = app.test_client()
REMOTE = {"REMOTE_ADDR": "192.168.1.50"}
HB = {"event_type": "heartbeat", "source_id": "laptop-2"}
results = []


def check(name, ok):
    results.append(bool(ok))
    print(f"  [{'PASS' if ok else 'FAIL'}] {name}")


os.environ.pop("SOC_API_KEY", None)
os.environ.pop("SOC_LAN_MODE", None)
print("Default mode (no --lan, no --key): behaves exactly as before")
check("remote computer can post an event", c.post("/api/ingest", json=HB, environ_overrides=REMOTE).status_code == 200)
check("remote computer can still reset data (nothing locked)", c.post("/api/data/reset", environ_overrides=REMOTE).status_code == 200)

print("With a key (--key demo123)")
os.environ["SOC_API_KEY"] = "demo123"
check("remote without key is rejected (401)", c.post("/api/ingest", json=HB, environ_overrides=REMOTE).status_code == 401)
check("remote with WRONG key is rejected (401)",
      c.post("/api/ingest", json=HB, headers={"X-API-Key": "nope"}, environ_overrides=REMOTE).status_code == 401)
check("remote with the right key is accepted",
      c.post("/api/ingest", json=HB, headers={"X-API-Key": "demo123"}, environ_overrides=REMOTE).status_code == 200)
check("the SOC computer itself needs no key", c.post("/api/ingest", json=HB).status_code == 200)

print("LAN mode (--lan)")
os.environ["SOC_LAN_MODE"] = "1"
check("remote computer can read the dashboard data", c.get("/api/summary", environ_overrides=REMOTE).status_code == 200)
check("remote computer cannot reset data (403)", c.post("/api/data/reset", environ_overrides=REMOTE).status_code == 403)
check("remote computer cannot change settings (403)", c.post("/api/config", json={}, environ_overrides=REMOTE).status_code == 403)
check("remote computer cannot start the simulator (403)", c.post("/api/sim/start", environ_overrides=REMOTE).status_code == 403)
check("the SOC computer itself can still reset data", c.post("/api/data/reset").status_code == 200)

print(f"\n{sum(results)}/{len(results)} checks passed.")
sys.exit(0 if all(results) else 1)
