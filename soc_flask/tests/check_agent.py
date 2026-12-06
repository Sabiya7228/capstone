"""
tests/check_agent.py - checks the monitoring agent WITHOUT touching your real SOC or Windows.

    python tests/check_agent.py

It starts a tiny fake SOC server on 127.0.0.1 (random port) and a temporary folder, then checks
the agent's safety rules, authentication header, retry queue, log privacy and single-instance lock.
"""
import http.server
import json
import logging
import os
import sys
import tempfile
import threading

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "agent"))
import soc_agent as A  # noqa: E402

results = []


def check(name, ok):
    results.append(bool(ok))
    print(f"  [{'PASS' if ok else 'FAIL'}] {name}")


# ---------------------------------------------------------------- fake SOC
class FakeSOC(http.server.BaseHTTPRequestHandler):
    received, key, mode = [], "demo123", "ok"

    def do_POST(self):
        body = json.loads(self.rfile.read(int(self.headers.get("Content-Length", 0))) or b"{}")
        if FakeSOC.mode == "down":
            self.connection.close()
            return
        if self.headers.get("X-API-Key") != FakeSOC.key:
            self.send_response(401)
            self.end_headers()
            self.wfile.write(b'{"ok":false}')
            return
        FakeSOC.received.append(body["events"])
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.end_headers()
        self.wfile.write(b'{"ok":true,"accepted":%d,"rejected":{}}' % len(body["events"]))

    def log_message(self, *a):
        pass


server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), FakeSOC)
threading.Thread(target=server.serve_forever, daemon=True).start()
URL = f"http://127.0.0.1:{server.server_port}"
tmp = tempfile.mkdtemp(prefix="agent_test_")


def write_cfg(**over):
    cfg = {"soc_url": URL, "api_key": "demo123", "source_id": "laptop-2", "heartbeat_seconds": 15}
    cfg.update(over)
    path = os.path.join(tmp, "config.json")
    with open(path, "w", encoding="utf-8-sig") as fh:          # BOM on purpose: PowerShell writes one
        json.dump(cfg, fh)
    return path


def fake_resolver(mapping):
    def r(host, port, proto=0):
        return [(2, 1, 6, "", (mapping[host], port))]
    return r


print("Safety: private networks only")
for ip in ("172.20.10.4", "192.168.1.20", "10.0.0.7", "127.0.0.1"):
    try:
        A.check_private_url(f"http://{ip}:5000")
        ok = True
    except A.ConfigError:
        ok = False
    check(f"accepts private address {ip}", ok)
for ip in ("8.8.8.8", "1.1.1.1"):
    try:
        A.check_private_url(f"http://{ip}:5000")
        ok = False
    except A.ConfigError:
        ok = True
    check(f"refuses public address {ip}", ok)
try:
    A.check_private_url("http://example.com:5000", fake_resolver({"example.com": "93.184.216.34"}))
    ok = False
except A.ConfigError:
    ok = True
check("refuses a hostname that resolves to a public address", ok)
try:
    A.check_private_url("ftp://192.168.1.2")
    ok = False
except A.ConfigError:
    ok = True
check("refuses a non-http address", ok)

print("Config validation")
check("valid config (with a PowerShell BOM) loads", A.load_config(write_cfg())["source_id"] == "laptop-2")
for label, over in (("empty API key", {"api_key": ""}), ("bad computer name", {"source_id": "bad name!"}),
                    ("heartbeat 1 s (too fast)", {"heartbeat_seconds": 1}),
                    ("public SOC address", {"soc_url": "http://8.8.8.8:5000"})):
    try:
        A.load_config(write_cfg(**over))
        ok = False
    except A.ConfigError:
        ok = True
    check(f"rejects {label}", ok)

print("Sending")
cfg = A.load_config(write_cfg())
log = A.make_logger(os.path.join(tmp, "logs"), console=False)
agent = A.Agent(cfg, log)
FakeSOC.received.clear()
check("heartbeat accepted by the SOC", agent.tick(now=1000.0))
hb = FakeSOC.received[-1][0]
check("heartbeat carries only the computer name, type and event type",
      hb == {"event_type": "heartbeat", "source_id": "laptop-2", "source_type": "endpoint"})

bad = A.Agent(A.load_config(write_cfg(api_key="wrong-key")), log)
check("wrong API key: refused, and the agent survives", bad.tick(now=1.0) is False and bad.state == "rejected")

print("Retry queue (SOC goes down, then comes back)")
class Collector:
    interval = 0
    def __init__(self):
        self.n = 0
    def poll(self):
        self.n += 1
        return [{"event_type": "login_attempt", "source_id": "laptop-2", "src_ip": "10.0.0.9",
                 "login_status": "failed", "username": f"u{self.n}"}]
q = A.Agent(cfg, log, collectors=[Collector()])
FakeSOC.received.clear()
FakeSOC.mode = "down"
fails = [q.tick(now=100.0 + i) for i in range(3)]
check("SOC down: sends fail without crashing", fails == [False, False, False] and q.state == "unreachable")
check("events collected while down are kept (3 waiting)", len(q.queue) == 3)
FakeSOC.mode = "ok"
q.collectors = []
check("SOC back: next cycle succeeds", q.tick(now=200.0))
delivered = [e["username"] for batch in FakeSOC.received for e in batch if e["event_type"] == "login_attempt"]
check("all waiting events delivered, in order, none lost", delivered == ["u1", "u2", "u3"])
beats = sum(1 for batch in FakeSOC.received for e in batch if e["event_type"] == "heartbeat")
check("old heartbeats were not queued (only 1 heartbeat sent after recovery)", beats == 1)

print("Privacy and process safety")
for h in log.handlers:
    h.flush()
log_text = open(os.path.join(tmp, "logs", "agent.log"), encoding="utf-8").read()
check("the API key never appears in the log file", "demo123" not in log_text and "wrong-key" not in log_text)
check("--check output hides the key", "demo123" not in A.mask("demo123") and A.mask("demo123").startswith("de"))
lock = os.path.join(tmp, "agent.lock")
check("first instance gets the lock", A.acquire_single_instance(lock))
import subprocess
second = subprocess.run([sys.executable, "-c",
                         f"import sys; sys.path.insert(0, r'{os.path.join(ROOT, 'agent')}'); import soc_agent as A; "
                         f"sys.exit(0 if A.acquire_single_instance(r'{lock}') else 7)"]).returncode
check("a second instance is refused", second == 7)

server.shutdown()
logging.shutdown()
print(f"\n{sum(results)}/{len(results)} checks passed.")
sys.exit(0 if all(results) else 1)
