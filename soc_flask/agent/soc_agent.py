"""
soc_agent.py - small, READ-ONLY monitoring agent for the SOC demo (version 0.2.0, Phase 2).

WHAT THIS VERSION DOES
  Every few seconds it sends one HEARTBEAT ("this computer is alive") to the SOC server.
  If the heartbeats stop, the SOC raises a Log Delay alert naming this computer.

WHAT IT DOES NOT DO (by design)
  * It collects no files, passwords, keystrokes, screenshots or network traffic.
  * It changes nothing on this computer: no settings, no firewall, no accounts.
  * It opens no ports and accepts no commands. It only makes outgoing requests.
  * It refuses to talk to anything that is not on a private network (10.x, 172.16-31.x,
    192.168.x, 127.x, 169.254.x), so it cannot send data to the internet.

Later phases add collectors (Windows failed logons, Windows Firewall log). They plug into
the same safe sender and retry queue defined here.

USAGE
    python soc_agent.py --config C:\\ProgramData\\SOCAgent\\config.json --check   (validate only, no network)
    python soc_agent.py --config C:\\ProgramData\\SOCAgent\\config.json --once    (send one heartbeat, exit)
    python soc_agent.py --config C:\\ProgramData\\SOCAgent\\config.json          (run until stopped)

Only the Python standard library is used. Nothing needs to be installed.
"""

import argparse
import ipaddress
import json
import logging
import logging.handlers
import os
import re
import signal
import socket
import sys
import threading
import time
import urllib.error
import urllib.request
from collections import deque
from urllib.parse import urlparse

AGENT_VERSION = "0.2.0"
MAX_QUEUE = 2000          # events kept while the SOC is unreachable (oldest dropped beyond this)
BATCH_SIZE = 200          # events per request
DEFAULTS = {"heartbeat_seconds": 15, "source_type": "endpoint"}
SOURCE_ID_RE = re.compile(r"^[A-Za-z0-9._-]{1,64}$")


class ConfigError(Exception):
    pass


# ---------------------------------------------------------------------------
# Safety: only ever talk to a private network
# ---------------------------------------------------------------------------
def check_private_url(url, resolver=socket.getaddrinfo):
    """Raise ConfigError unless `url` is http(s) and EVERY address it resolves to is private."""
    p = urlparse(url)
    if p.scheme not in ("http", "https") or not p.hostname:
        raise ConfigError(f"soc_url must look like http://192.168.1.20:5000 (got: {url!r})")
    try:
        infos = resolver(p.hostname, p.port or (443 if p.scheme == "https" else 80), proto=socket.IPPROTO_TCP)
    except OSError as e:
        raise ConfigError(f"cannot resolve SOC address {p.hostname!r}: {e}")
    addrs = {i[4][0].split("%")[0] for i in infos}
    if not addrs:
        raise ConfigError(f"SOC address {p.hostname!r} did not resolve to anything")
    for a in addrs:
        ip = ipaddress.ip_address(a)
        if not (ip.is_private or ip.is_loopback or ip.is_link_local):
            raise ConfigError(f"SOC address {p.hostname!r} resolves to {a}, which is NOT a private LAN address. "
                              "Refusing to send anything outside your private network.")
    return sorted(addrs)


def load_config(path, resolver=socket.getaddrinfo):
    try:
        with open(path, encoding="utf-8-sig") as fh:          # utf-8-sig: PowerShell writes a BOM
            raw = json.load(fh)
    except FileNotFoundError:
        raise ConfigError(f"config file not found: {path}")
    except (json.JSONDecodeError, OSError) as e:
        raise ConfigError(f"config file is not valid JSON: {e}")
    if not isinstance(raw, dict):
        raise ConfigError("config file must contain a JSON object")
    cfg = {**DEFAULTS, **raw}
    for k in ("soc_url", "api_key", "source_id"):
        if not isinstance(cfg.get(k), str) or not cfg[k].strip():
            raise ConfigError(f"config is missing '{k}'")
    cfg["soc_url"] = cfg["soc_url"].strip().rstrip("/")
    cfg["api_key"] = cfg["api_key"].strip()
    cfg["source_id"] = cfg["source_id"].strip()
    if not SOURCE_ID_RE.match(cfg["source_id"]):
        raise ConfigError("source_id may only contain letters, digits, dot, dash, underscore (max 64)")
    hb = cfg["heartbeat_seconds"]
    if not isinstance(hb, int) or isinstance(hb, bool) or not 5 <= hb <= 300:
        raise ConfigError("heartbeat_seconds must be a whole number between 5 and 300")
    cfg["_resolved"] = check_private_url(cfg["soc_url"], resolver)
    return cfg


def mask(secret):
    return (secret[:2] + "*" * max(len(secret) - 2, 3)) if secret else ""


# ---------------------------------------------------------------------------
# Sending
# ---------------------------------------------------------------------------
class Sender:
    """POST a batch of events to /api/ingest with the shared key. Never raises."""

    def __init__(self, cfg, timeout=10):
        self.url = cfg["soc_url"] + "/api/ingest"
        self.key = cfg["api_key"]
        self.timeout = timeout

    def post(self, events):
        body = json.dumps({"events": events}).encode()
        req = urllib.request.Request(self.url, data=body, method="POST", headers={
            "Content-Type": "application/json", "X-API-Key": self.key, "User-Agent": f"soc-agent/{AGENT_VERSION}"})
        try:
            with urllib.request.urlopen(req, timeout=self.timeout) as r:
                json.loads(r.read() or b"{}")
                return True, "ok"
        except urllib.error.HTTPError as e:
            if e.code == 401:
                return False, "rejected: the SOC refused the API key (HTTP 401)"
            if e.code == 403:
                return False, "rejected: the SOC refused this computer (HTTP 403)"
            return False, f"error: SOC answered HTTP {e.code}"
        except (urllib.error.URLError, socket.timeout, OSError, ValueError) as e:
            return False, f"unreachable: {getattr(e, 'reason', e)}"


class Agent:
    def __init__(self, cfg, log, sender=None, collectors=None):
        self.cfg, self.log = cfg, log
        self.sender = sender or Sender(cfg)
        self.collectors = list(collectors or [])     # later phases: objects with .interval and .poll() -> [event]
        self.queue = deque(maxlen=MAX_QUEUE)          # collected events waiting for the SOC (heartbeats are never queued)
        self._next_poll = {}
        self.state = None                             # "ok" / "rejected" / "unreachable" / "error" (log only on change)
        self._last_reminder = 0.0

    def heartbeat_event(self):
        return {"event_type": "heartbeat", "source_id": self.cfg["source_id"], "source_type": self.cfg["source_type"]}

    def _poll_collectors(self, now):
        for c in self.collectors:
            if now >= self._next_poll.get(id(c), 0):
                self._next_poll[id(c)] = now + getattr(c, "interval", 10)
                try:
                    self.queue.extend(c.poll())
                except Exception as e:                # a broken collector must never stop the heartbeat
                    self.log.warning("collector %s failed: %s", type(c).__name__, e)

    def tick(self, now=None):
        """One cycle: collect, then send heartbeat + queued events. Returns True if the SOC accepted it."""
        now = time.monotonic() if now is None else now
        self._poll_collectors(now)
        batch = [self.queue.popleft() for _ in range(min(BATCH_SIZE - 1, len(self.queue)))]
        ok, msg = self.sender.post([self.heartbeat_event()] + batch)
        if not ok:
            for ev in reversed(batch):                # keep order, retry next cycle
                self.queue.appendleft(ev)
        new_state = "ok" if ok else msg.split(":")[0]
        if new_state != self.state or (not ok and now - self._last_reminder > 300):
            self._last_reminder = now
            if ok:
                self.log.info("connected to the SOC; heartbeats are being accepted")
            else:
                self.log.warning("%s (will keep retrying; %d event(s) waiting)", msg, len(self.queue))
            self.state = new_state
        return ok

    def run(self, stop, once=False):
        next_beat = 0.0
        while not stop.is_set():
            now = time.monotonic()
            if now >= next_beat:
                ok = self.tick(now)
                if once:
                    return 0 if ok else 1
                next_beat = now + self.cfg["heartbeat_seconds"]
            stop.wait(1.0)
        return 0


# ---------------------------------------------------------------------------
# Process plumbing: single instance, logging, shutdown
# ---------------------------------------------------------------------------
_lock_handle = None


def acquire_single_instance(lock_path):
    """True if we are the only agent running. The OS releases the lock automatically if we die."""
    global _lock_handle
    os.makedirs(os.path.dirname(lock_path), exist_ok=True)
    fh = open(lock_path, "a+")
    try:
        if os.name == "nt":
            import msvcrt
            fh.seek(0)
            msvcrt.locking(fh.fileno(), msvcrt.LK_NBLCK, 1)
        else:
            import fcntl
            fcntl.flock(fh, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except OSError:
        fh.close()
        return False
    _lock_handle = fh
    return True


def make_logger(log_dir, console=True):
    log = logging.getLogger("soc-agent")
    log.setLevel(logging.INFO)
    log.handlers.clear()
    fmt = logging.Formatter("%(asctime)s %(levelname)s %(message)s")
    try:
        os.makedirs(log_dir, exist_ok=True)
        fh = logging.handlers.RotatingFileHandler(os.path.join(log_dir, "agent.log"), maxBytes=200_000,
                                                  backupCount=2, encoding="utf-8")
        fh.setFormatter(fmt)
        log.addHandler(fh)
    except OSError:
        pass                                           # no writable log folder: console only
    if console and sys.stderr is not None:             # pythonw has no console
        ch = logging.StreamHandler()
        ch.setFormatter(fmt)
        log.addHandler(ch)
    return log


def default_config_path():
    base = os.path.join(os.environ.get("ProgramData", os.path.expanduser("~")), "SOCAgent") if os.name == "nt" \
        else os.path.expanduser("~/.soc_agent")
    return os.path.join(base, "config.json")


def main(argv=None):
    ap = argparse.ArgumentParser(description="Read-only SOC monitoring agent (heartbeat).")
    ap.add_argument("--config", default=default_config_path())
    ap.add_argument("--check", action="store_true", help="validate the config and print it (key hidden); no network")
    ap.add_argument("--once", action="store_true", help="send one heartbeat and exit (exit code 0 = accepted)")
    a = ap.parse_args(argv)

    try:
        cfg = load_config(a.config)
    except ConfigError as e:
        print(f"CONFIG PROBLEM: {e}", file=sys.stderr)
        return 2
    if a.check:
        print(f"config OK: {a.config}")
        print(f"  SOC address : {cfg['soc_url']}  (private: {', '.join(cfg['_resolved'])})")
        print(f"  computer id : {cfg['source_id']}")
        print(f"  heartbeat   : every {cfg['heartbeat_seconds']} s")
        print(f"  API key     : {mask(cfg['api_key'])}")
        return 0

    log = make_logger(os.path.join(os.path.dirname(os.path.abspath(a.config)), "logs"), console=True)
    if not a.once and not acquire_single_instance(os.path.join(os.path.dirname(os.path.abspath(a.config)), "agent.lock")):
        log.error("another agent instance is already running; exiting")
        return 3
    log.info("SOC agent %s started. Authorised, read-only monitoring of THIS computer as '%s'. "
             "Sends: heartbeat only. Destination: %s. Collects no files, passwords or traffic.",
             AGENT_VERSION, cfg["source_id"], cfg["soc_url"])
    stop = threading.Event()
    for sig in ("SIGINT", "SIGTERM", "SIGBREAK"):
        if hasattr(signal, sig):
            signal.signal(getattr(signal, sig), lambda *_: stop.set())
    rc = Agent(cfg, log).run(stop, once=a.once)
    log.info("SOC agent stopped")
    return rc


if __name__ == "__main__":
    sys.exit(main())
