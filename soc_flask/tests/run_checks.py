"""
tests/run_checks.py - one-command self-check for the SOC system.

    python tests/run_checks.py

Runs every scenario (failed logins, ML network threats, log delay, auto-block,
allowlist, false positives, analyst actions, reports) against a TEMPORARY database,
so your real soc_system.db and settings are never touched. Takes about 20 seconds.
Prints PASS / FAIL per check and exits with code 1 if anything fails.
"""

import os
import random
import shutil
import sys
import tempfile
from datetime import datetime, timedelta

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

import config  # noqa: E402

TMP = tempfile.mkdtemp(prefix="soc_check_")
config.DB_PATH = os.path.join(TMP, "check.db")                 # temporary database
config.update_settings({                                       # known defaults, not saved to disk
    "LOG_DELAY_THRESHOLD_SECONDS": 180, "FAILED_LOGIN_THRESHOLD": 10, "FAILED_LOGIN_WINDOW_SECONDS": 300,
    "IP_BLOCK_DURATION_HOURS": 24, "AUTO_RESPONSE_ENABLED": True, "ML_ENABLED": True}, persist=False)

from flask import Flask  # noqa: E402

import traffic as T  # noqa: E402
from api import api  # noqa: E402
from db.database import get_connection, init_db  # noqa: E402
from detection.ml_detector import load_or_train  # noqa: E402
from engine import engine  # noqa: E402

results = []


def check(name, ok, detail=""):
    results.append(bool(ok))
    print(f"  [{'PASS' if ok else 'FAIL'}] {name}" + (f"  ({detail})" if detail and not ok else ""))


def alerts(**where):
    sql, params = "SELECT * FROM alerts WHERE 1=1", []
    for k, v in where.items():
        sql += f" AND {k} = ?"; params.append(v)
    with get_connection() as c:
        return [dict(r) for r in c.execute(sql + " ORDER BY alert_id", params)]


def blocked(ip):
    with get_connection() as c:
        return c.execute("SELECT 1 FROM blocked_ips WHERE ip = ? AND active = 1", (ip,)).fetchone() is not None


def send_failed(ip, n, user="admin"):
    for _ in range(n):
        engine.ingest(T.failed_login_event(datetime.now(), ip, user))


def main():
    print("Preparing (the ML model trains on first run, a few seconds)...")
    init_db()
    engine.model = load_or_train()
    rng = random.Random(11)

    print("\nProblem 1 - network threats (machine learning)")
    start = datetime.now() - timedelta(seconds=260)
    for i in range(360):                                       # ~0.7 s apart, like real pacing
        engine.ingest(T.normal_network_event(start + timedelta(seconds=i * 0.7), rng=rng))
    check("360 normal firewall events raise no network alert", not alerts(alert_type="NETWORK_THREAT"))
    for _ in range(5):
        engine.ingest({"event_type": "network_connection", "source_id": "firewall-test", "src_ip": "192.168.1.50",
                       "dst_ip": "198.51.100.9", "protocol": "TCP", "port": 443, "bytes_transferred": 1500})
    check("ordinary web connections raise no alert", not alerts(alert_type="NETWORK_THREAT"))
    for i in range(7):
        engine.ingest({"event_type": "network_connection", "source_id": "firewall-test", "src_ip": "203.0.113.7",
                       "dst_ip": "198.51.100.9", "protocol": "TCP", "port": 4444, "bytes_transferred": 900000})
    a = alerts(alert_type="NETWORK_THREAT", src_ip="203.0.113.7")
    check("repeated huge transfers to port 4444: one Critical ML alert", len(a) == 1 and a[0]["severity"] == "Critical"
          and a[0]["detection_method"] == "ML", str(a))
    check("... and the source IP was auto-blocked", blocked("203.0.113.7"))
    t0 = datetime.now() - timedelta(seconds=20)
    for i in range(40):
        engine.ingest(T.portscan_event(t0 + timedelta(seconds=i * 0.5), "203.0.113.50", rng=rng))
    a = alerts(alert_type="NETWORK_THREAT", src_ip="203.0.113.50")
    check("port scan (40 probes): one Critical alert, grouped", len(a) == 1 and a[0]["severity"] == "Critical", str(a))
    check("... and the scanner was auto-blocked", blocked("203.0.113.50"))

    print("\nProblem 3 - repeated failed logins (rule)")
    send_failed("10.0.0.5", 9)
    check("9 failed logins: no alert (below threshold 10)", not alerts(alert_type="AUTH_FAILURE", src_ip="10.0.0.5"))
    send_failed("10.0.0.5", 3)
    a = alerts(alert_type="AUTH_FAILURE", src_ip="10.0.0.5")
    check("12 failed logins: Moderate alert", len(a) == 1 and a[0]["severity"] == "Moderate", str(a))
    check("... and NOT blocked (below the auto-block bar)", not blocked("10.0.0.5"))
    send_failed("10.0.0.5", 8)
    a = alerts(alert_type="AUTH_FAILURE", src_ip="10.0.0.5")
    check("20 failed logins: the SAME alert escalates to Critical (no duplicates)",
          len(a) == 1 and a[0]["severity"] == "Critical", str(a))
    check("... and the IP is now auto-blocked", blocked("10.0.0.5"))
    send_failed("127.0.0.1", 25)
    a = alerts(alert_type="AUTH_FAILURE", src_ip="127.0.0.1")
    check("allowlisted 127.0.0.1: Critical alert raised", len(a) == 1 and a[0]["severity"] == "Critical")
    check("... but never blocked (allowlist safety net)", not blocked("127.0.0.1"))
    send_failed("192.168.1.120", 5, "carol")
    engine.ingest(T.success_login_event(datetime.now(), "192.168.1.120", "carol"))
    check("mistyped password (5 fails then success): no alert", not alerts(alert_type="AUTH_FAILURE", src_ip="192.168.1.120"))

    print("\nProblem 2 - delayed / missing logs (rule + clock)")
    config.update_settings({"LOG_DELAY_THRESHOLD_SECONDS": 6}, persist=False)
    engine.ingest({"event_type": "heartbeat", "source_id": "check-agent",
                   "timestamp": (datetime.now() - timedelta(seconds=10)).isoformat()})
    engine.check_log_delays()
    a = alerts(alert_type="LOG_DELAY", source_id="check-agent")
    check("source silent for 10 s (limit 6 s): Log Delay alert", len(a) == 1 and a[0]["status"] == "OPEN", str(a))
    check("... it is Moderate and has no IP to block", a and a[0]["severity"] == "Moderate" and a[0]["src_ip"] is None)
    engine.ingest({"event_type": "heartbeat", "source_id": "check-agent"})
    engine.check_log_delays()
    check("logs resume: the alert closes by itself", alerts(alert_type="LOG_DELAY", source_id="check-agent")[0]["status"] == "RESOLVED")
    config.update_settings({"LOG_DELAY_THRESHOLD_SECONDS": 180}, persist=False)

    print("\nConfigurability")
    config.update_settings({"FAILED_LOGIN_THRESHOLD": 5}, persist=False)
    send_failed("10.9.9.9", 6)
    check("threshold lowered to 5: 6 failures now alert", len(alerts(alert_type="AUTH_FAILURE", src_ip="10.9.9.9")) == 1)
    config.update_settings({"FAILED_LOGIN_THRESHOLD": 10}, persist=False)
    _, errs = config.update_settings({"FAILED_LOGIN_THRESHOLD": 0}, persist=False)
    check("invalid setting (threshold 0) is rejected", bool(errs))
    config.update_settings({"AUTO_RESPONSE_ENABLED": False}, persist=False)
    send_failed("10.7.7.7", 25)
    check("auto-response OFF: Critical alert but no block", alerts(src_ip="10.7.7.7")[0]["severity"] == "Critical" and not blocked("10.7.7.7"))
    config.update_settings({"AUTO_RESPONSE_ENABLED": True}, persist=False)

    print("\nAPI, analyst actions and reports")
    app = Flask(__name__); app.register_blueprint(api); c = app.test_client()
    check("GET /api/summary", c.get("/api/summary").status_code == 200)
    q = c.get("/api/alerts").get_json()["queue"]
    check("alert queue lists alerts, most severe first", q and q[0]["priority"] == "Critical")
    target = next(x for x in q if x["source"] == "10.9.9.9")
    check("acknowledge an alert", c.post(f"/api/alerts/{target['alert_id']}/acknowledge").status_code == 200)
    check("mark an alert as false positive (removed from queue)",
          c.post(f"/api/alerts/{target['alert_id']}/false-positive").status_code == 200
          and all(x["alert_id"] != target["alert_id"] for x in c.get("/api/alerts").get_json()["queue"]))
    check("manual restrict of an allowlisted IP is refused", c.post("/api/auth/restrict", json={"ip": "127.0.0.1"}).status_code == 400)
    check("manual restrict of a normal IP works", c.post("/api/auth/restrict", json={"ip": "10.1.1.1"}).status_code == 200 and blocked("10.1.1.1"))
    check("unblock works", c.post("/api/blocks/unblock", json={"ip": "10.1.1.1"}).status_code == 200 and not blocked("10.1.1.1"))
    check("policy dry-run answers", "message" in c.post("/api/response/test-policy").get_json())
    check("ingest rejects bad events", c.post("/api/ingest", json={"event_type": "bogus", "source_id": "x"}).status_code == 400)
    check("auth, log-health and response screens load", all(c.get(u).status_code == 200 for u in
          ("/api/auth/summary", "/api/logs/health", "/api/response/history", "/api/events?q=203.0.113")))
    check("reports download (alerts CSV, incident CSV, SOC report)", all(c.get(u).status_code == 200 for u in
          ("/api/report/alerts.csv", "/api/report/incidents.csv", "/api/report/soc.html")))
    with get_connection() as conn:
        n = conn.execute("SELECT COUNT(*) FROM response_log").fetchone()[0]
    check("every action is in the audit trail", n >= 8)


try:
    main()
finally:
    shutil.rmtree(TMP, ignore_errors=True)

passed, total = sum(results), len(results)
print(f"\n{passed}/{total} checks passed.")
sys.exit(0 if passed == total else 1)
