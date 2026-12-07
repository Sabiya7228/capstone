"""
soc_agent.py - small, READ-ONLY monitoring agent for the SOC demo (version 0.4.0).

WHAT IT DOES
  1. Sends a HEARTBEAT ("this computer is alive") to the SOC every few seconds.
     If the heartbeats stop, the SOC raises a Log Delay alert naming this computer.
  2. OPTIONAL (config "collectors": {"failed_logons": true}):
     reads FAILED Windows logon events (Security log, event 4625) and sends the time,
     the user name that was tried, and the source IP. The SOC raises the "repeated failed logins" alert.
  3. OPTIONAL (config "collectors": {"firewall_log": true}):
     reads the Windows Firewall LOG FILE and sends one record per BLOCKED inbound TCP/UDP connection
     attempt: source IP, destination IP, port, protocol, packet size. The SOC's ML model flags port scans.

WHAT THIS IS NOT
  The firewall collector is NOT packet capture. It only sees connection attempts that this computer's
  Windows Firewall blocked and logged: no payloads, no allowed traffic, no other computers' traffic.

WHAT IT DOES NOT DO (by design)
  * It never reads or sends passwords (Windows does not record them), files, keystrokes, screenshots
    or packet contents.
  * It changes nothing on this computer. (Turning on the two Windows logging settings is done
    separately, visibly and reversibly, by audit_logon.ps1 and firewall_logging.ps1.)
  * It opens no ports and accepts no commands. It only makes outgoing requests.
  * It refuses to talk to anything that is not on a private network (10.x, 172.16-31.x,
    192.168.x, 127.x, 169.254.x), so it cannot send data to the internet.

USAGE
    python soc_agent.py --config C:\\ProgramData\\SOCAgent\\config.json --check   (validate only, sends nothing)
    python soc_agent.py --config C:\\ProgramData\\SOCAgent\\config.json --once    (one cycle, then exit)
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
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.request
import xml.etree.ElementTree as ET
from collections import deque
from urllib.parse import urlparse

AGENT_VERSION = "0.4.0"
MAX_QUEUE = 5000          # events kept while the SOC is unreachable (oldest dropped beyond this)
BATCH_SIZE = 200          # events per request
DEFAULTS = {"heartbeat_seconds": 15, "source_type": "endpoint"}
KNOWN_COLLECTORS = ("failed_logons", "firewall_log")
SOURCE_ID_RE = re.compile(r"^[A-Za-z0-9._-]{1,64}$")
CREATE_NO_WINDOW = 0x08000000


class ConfigError(Exception):
    pass


class AccessDenied(Exception):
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
    col = raw.get("collectors", {})
    if not isinstance(col, dict):
        raise ConfigError("collectors must be an object such as {\"failed_logons\": true}")
    for name, on in col.items():
        if name not in KNOWN_COLLECTORS:
            raise ConfigError(f"unknown collector {name!r} (known: {', '.join(KNOWN_COLLECTORS)})")
        if not isinstance(on, bool):
            raise ConfigError(f"collector {name!r} must be true or false")
    cfg["collectors"] = dict(col)
    if "firewall_log_path" in cfg and not isinstance(cfg["firewall_log_path"], str):
        raise ConfigError("firewall_log_path must be text")
    cfg["_resolved"] = check_private_url(cfg["soc_url"], resolver)
    return cfg


def mask(secret):
    return (secret[:2] + "*" * max(len(secret) - 2, 3)) if secret else ""


# ---------------------------------------------------------------------------
# Small persistent state (so a restart neither loses nor re-reads events)
# ---------------------------------------------------------------------------
class StateFile:
    def __init__(self, path):
        self.path, self.data = path, {}
        try:
            with open(path, encoding="utf-8") as fh:
                loaded = json.load(fh)
            if isinstance(loaded, dict):
                self.data = loaded
        except (OSError, ValueError):
            pass

    def get(self, key, default=None):
        return self.data.get(key, default)

    def set(self, key, value):
        self.data[key] = value
        tmp = self.path + ".tmp"
        try:
            with open(tmp, "w", encoding="utf-8") as fh:
                json.dump(self.data, fh)
            os.replace(tmp, self.path)
        except OSError:
            pass                                       # not fatal: worst case an event is re-sent after a restart


def own_lan_ip(target_host=None):
    """The IP this computer uses on the LAN (towards the SOC). Sends nothing: a UDP 'connect' only picks a route."""
    for host in (target_host, "192.0.2.1"):
        if not host:
            continue
        try:
            s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            s.connect((host, 9))
            ip = s.getsockname()[0]
            s.close()
            if ip and not ip.startswith("127."):
                return ip
        except OSError:
            pass
    return "127.0.0.1"


class _Collector:
    """Shared plumbing: log a status line only when it changes."""
    status = None

    def _note(self, status, message):
        if status != self.status:
            self.status = status
            (self.log.info if status == "ok" else self.log.warning)("%s collector: %s", self.name, message)

    def acknowledge(self, pos):
        """The SOC accepted events up to position `pos`: only now is the checkpoint saved."""
        if pos is not None and (self.committed is None or pos > self.committed):
            self.committed = pos
            self.state.set(self.state_key, pos)


# ---------------------------------------------------------------------------
# Collector 1: failed Windows logons (Security log, event 4625)
# ---------------------------------------------------------------------------
EVT_NS = {"e": "http://schemas.microsoft.com/win/2004/08/events/event"}
LOCAL_ADDRESSES = {"", "-", "::1", "127.0.0.1", "0.0.0.0", "::", "localhost"}
QUERY_PAGE = 200
MAX_PAGES = 5


def run_wevtutil(args, timeout=30):
    """Run the built-in Windows tool `wevtutil` (read-only) and return its text output."""
    try:
        r = subprocess.run(["wevtutil"] + list(args), capture_output=True, timeout=timeout,
                           creationflags=CREATE_NO_WINDOW if os.name == "nt" else 0)
    except FileNotFoundError:
        raise RuntimeError("wevtutil not found (this collector works on Windows only)")
    except subprocess.TimeoutExpired:
        raise RuntimeError("wevtutil timed out")
    if r.returncode == 5:
        raise AccessDenied()
    if r.returncode != 0:
        raise RuntimeError(f"wevtutil exit code {r.returncode}")
    return r.stdout.decode("utf-8", errors="replace")


def security_log_access(runner=run_wevtutil):
    """(ok, message): can this process read the Windows Security log?"""
    try:
        runner(["qe", "Security", "/c:1", "/f:xml"])
        return True, "Security log is readable"
    except AccessDenied:
        return False, "access denied: run as Administrator (the installed task runs as SYSTEM)"
    except RuntimeError as e:
        return False, str(e)


def parse_4625(xml_text):
    """wevtutil XML -> [{rid, time, user, ip}] for event 4625 only. Never raises."""
    text = re.sub(r"<\?xml[^>]*\?>", "", xml_text or "")
    try:
        root = ET.fromstring("<Events>" + text + "</Events>")
    except ET.ParseError:
        return []
    out = []
    for ev in root.findall("e:Event", EVT_NS):
        try:
            if ev.findtext("e:System/e:EventID", namespaces=EVT_NS) != "4625":
                continue
            rid = int(ev.findtext("e:System/e:EventRecordID", namespaces=EVT_NS))
            when = ev.find("e:System/e:TimeCreated", EVT_NS).get("SystemTime")
            data = {d.get("Name"): (d.text or "") for d in ev.findall("e:EventData/e:Data", EVT_NS)}
        except (TypeError, ValueError, AttributeError):
            continue
        out.append({"rid": rid, "time": when, "user": data.get("TargetUserName", ""), "ip": data.get("IpAddress", "")})
    return out


def to_login_event(rec, source_id, own_ip):
    """One parsed 4625 -> one SOC 'login_attempt' event. Only time, user name tried, and source IP are sent."""
    ip = (rec["ip"] or "").strip().split("%")[0]
    if ip.lower().startswith("::ffff:"):
        ip = ip[7:]
    if ip.lower() in LOCAL_ADDRESSES:
        ip = own_ip                                      # attempt made on this very computer
    else:
        try:
            ipaddress.ip_address(ip)
        except ValueError:
            ip = own_ip
    user = (rec["user"] or "").strip()
    if user in ("", "-"):
        user = "unknown"
    return {"event_type": "login_attempt", "source_id": source_id,
            "timestamp": re.sub(r"(\.\d{6})\d+", r"\1", rec["time"] or ""),
            "src_ip": ip, "username": user[:64], "login_status": "failed",
            "_rid": rec["rid"], "_collector": "failed_logons"}       # keys starting with _ are never sent


class FailedLogonCollector(_Collector):
    name = "failed_logons"
    state_key = "failed_logons_committed"
    interval = 5

    def __init__(self, cfg, log, state, runner=run_wevtutil, own_ip=None):
        self.cfg, self.log, self.state, self.runner = cfg, log, state, runner
        self.source_id = cfg["source_id"]
        self._own_ip = own_ip
        self._target = urlparse(cfg["soc_url"]).hostname
        self.committed = state.get(self.state_key)       # last record the SOC has accepted
        self.cursor = self.committed                      # last record we have read

    def _ip(self):
        if self._own_ip is None or self._own_ip.startswith("127."):
            self._own_ip = own_lan_ip(self._target)
        return self._own_ip

    def _newest_record_id(self):
        out = self.runner(["qe", "Security", "/q:*[System[(EventID=4625)]]", "/f:xml", "/c:1", "/rd:true"])
        return max((r["rid"] for r in parse_4625(out)), default=0)

    def poll(self):
        try:
            if self.cursor is None:                       # first ever run: start from NOW, no history
                self.cursor = self._newest_record_id()
                self.committed = self.cursor
                self.state.set(self.state_key, self.committed)
            events = []
            for _ in range(MAX_PAGES):
                out = self.runner(["qe", "Security", f"/q:*[System[(EventID=4625) and (EventRecordID>{self.cursor})]]",
                                   "/f:xml", f"/c:{QUERY_PAGE}", "/rd:false"])
                recs = parse_4625(out)
                if not recs:
                    break
                for r in recs:
                    events.append(to_login_event(r, self.source_id, self._ip()))
                    self.cursor = max(self.cursor, r["rid"])
                if len(recs) < QUERY_PAGE:
                    break
            self._note("ok", "reading the Windows Security log")
            if events:
                self.log.info("failed_logons collector: %d new failed logon event(s)", len(events))
            return events
        except AccessDenied:
            self._note("denied", "cannot read the Security log (access denied). Run the agent as Administrator/SYSTEM.")
        except RuntimeError as e:
            self._note("error", str(e))
        return []


# ---------------------------------------------------------------------------
# Collector 2: Windows Firewall log (blocked inbound connection attempts)
# ---------------------------------------------------------------------------
FW_DEFAULT_PATH = r"%SystemRoot%\System32\LogFiles\Firewall\pfirewall.log"
FW_STD_FIELDS = ("date time action protocol src-ip dst-ip src-port dst-port size tcpflags tcpsyn tcpack "
                 "tcpwin icmptype icmpcode info path").split()
NOISE_UDP_PORTS = {67, 68, 137, 138, 1900, 5353, 5355}      # DHCP, NetBIOS, SSDP, mDNS, LLMNR chatter
MAX_EVENTS_PER_POLL = 500
MAX_READ_BYTES = 2_000_000


def parse_firewall_line(line, cols):
    """One pfirewall.log line -> {src, dst, proto, port, size} for a blocked INBOUND TCP/UDP attempt, else None."""
    if not line or line.startswith("#"):
        return None
    p = line.split()
    try:
        if p[cols["action"]] != "DROP" or p[cols["path"]] != "RECEIVE":
            return None
        proto = p[cols["protocol"]].upper()
        if proto not in ("TCP", "UDP"):
            return None
        src, dst = p[cols["src-ip"]], p[cols["dst-ip"]]
        port, size = int(p[cols["dst-port"]]), int(p[cols["size"]])
        s, d = ipaddress.ip_address(src), ipaddress.ip_address(dst)
    except (KeyError, IndexError, ValueError):
        return None
    if s.version != 4 or d.version != 4:
        return None
    if s.is_multicast or s.is_loopback or s.is_unspecified or s.is_link_local:
        return None
    if d.is_multicast or d.is_loopback or d.is_unspecified or dst == "255.255.255.255" or dst.endswith(".255"):
        return None                                     # broadcasts / multicast: background noise
    if proto == "UDP" and port in NOISE_UDP_PORTS:
        return None
    return {"src": src, "dst": dst, "proto": proto, "port": port, "size": size}


def read_fw_header(fh):
    fh.seek(0)
    for line in fh.read(4096).decode("ascii", "ignore").splitlines():
        if line.startswith("#Fields:"):
            return {name: i for i, name in enumerate(line.split()[1:])}
    return {name: i for i, name in enumerate(FW_STD_FIELDS)}


class FirewallLogCollector(_Collector):
    name = "firewall_log"
    state_key = "firewall_committed"
    interval = 3

    def __init__(self, cfg, log, state):
        self.cfg, self.log, self.state = cfg, log, state
        self.path = os.path.expandvars(cfg.get("firewall_log_path") or FW_DEFAULT_PATH)
        self.source_id = cfg["source_id"]
        self.committed = state.get(self.state_key)       # byte position the SOC has accepted
        self.cursor = self.committed                      # byte position we have read to
        self.cols = None
        self._seen_missing = False

    def poll(self):
        try:
            size = os.path.getsize(self.path)
        except OSError:
            self._seen_missing = True
            self._note("missing", f"firewall log not found yet ({self.path}). "
                                  "Turn on blocked-connection logging with firewall_logging.ps1 -Enable")
            return []
        if self.cursor is None:                           # first run: start from NOW (or from 0 if the log was just created)
            self.cursor = 0 if self._seen_missing else size
            self.committed = self.cursor
            self.state.set(self.state_key, self.committed)
        if size < self.cursor:                            # Windows rotated or cleared the log
            self.cursor = self.committed = 0
            self.state.set(self.state_key, 0)
        if size == self.cursor:
            self._note("ok", "reading the Windows Firewall log")
            return []
        try:
            with open(self.path, "rb") as fh:
                if self.cols is None:
                    self.cols = read_fw_header(fh)
                fh.seek(self.cursor)
                chunk = fh.read(MAX_READ_BYTES)
        except PermissionError:
            self._note("denied", "cannot read the firewall log (access denied). Run the agent as Administrator/SYSTEM.")
            return []
        except OSError as e:
            self._note("error", f"cannot read the firewall log: {e}")
            return []
        end = chunk.rfind(b"\n")
        if end < 0:
            return []
        events, pos = [], self.cursor
        for raw in chunk[:end + 1].splitlines(keepends=True):
            pos += len(raw)
            rec = parse_firewall_line(raw.decode("ascii", "ignore").strip(), self.cols)
            if rec:
                events.append({"event_type": "network_connection", "source_id": self.source_id,
                               "src_ip": rec["src"], "dst_ip": rec["dst"], "protocol": rec["proto"],
                               "port": rec["port"], "bytes_transferred": rec["size"],
                               "_rid": pos, "_collector": "firewall_log"})   # no timestamp: the SOC stamps arrival time
            if len(events) >= MAX_EVENTS_PER_POLL:
                break
        self.cursor = pos
        self._note("ok", "reading the Windows Firewall log")
        if events:
            self.log.info("firewall_log collector: %d blocked inbound connection attempt(s)", len(events))
        return events


def build_collectors(cfg, log, state):
    collectors = []
    if cfg["collectors"].get("failed_logons"):
        collectors.append(FailedLogonCollector(cfg, log, state))
    if cfg["collectors"].get("firewall_log"):
        collectors.append(FirewallLogCollector(cfg, log, state))
    return collectors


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


def public_event(ev):
    return {k: v for k, v in ev.items() if not k.startswith("_")}


class Agent:
    def __init__(self, cfg, log, sender=None, collectors=None):
        self.cfg, self.log = cfg, log
        self.sender = sender or Sender(cfg)
        self.collectors = list(collectors or [])     # objects with .interval and .poll() -> [event]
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

    def _acknowledge(self, batch):
        """The SOC accepted `batch`: tell each collector how far it may move its saved checkpoint."""
        highest = {}
        for ev in batch:
            if "_rid" in ev and "_collector" in ev:
                highest[ev["_collector"]] = max(highest.get(ev["_collector"], 0), ev["_rid"])
        for c in self.collectors:
            if getattr(c, "name", None) in highest and hasattr(c, "acknowledge"):
                c.acknowledge(highest[c.name])

    def tick(self, now=None):
        """One cycle: collect, then send heartbeat + queued events. Returns True if the SOC accepted it."""
        now = time.monotonic() if now is None else now
        self._poll_collectors(now)
        batch = [self.queue.popleft() for _ in range(min(BATCH_SIZE - 1, len(self.queue)))]
        ok, msg = self.sender.post([self.heartbeat_event()] + [public_event(e) for e in batch])
        if ok:
            self._acknowledge(batch)
        else:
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
            else:
                # between heartbeats keep collecting and flushing, so alerts appear within seconds
                if self.collectors and any(now >= self._next_poll.get(id(c), 0) for c in self.collectors):
                    self.tick(now)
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
    ap = argparse.ArgumentParser(description="Read-only SOC monitoring agent.")
    ap.add_argument("--config", default=default_config_path())
    ap.add_argument("--check", action="store_true", help="validate the config and print it (key hidden); sends nothing")
    ap.add_argument("--once", action="store_true", help="run one cycle and exit (exit code 0 = SOC accepted it)")
    a = ap.parse_args(argv)

    try:
        cfg = load_config(a.config)
    except ConfigError as e:
        print(f"CONFIG PROBLEM: {e}", file=sys.stderr)
        return 2
    enabled = sorted(k for k, v in cfg["collectors"].items() if v)
    if a.check:
        print(f"config OK: {a.config}")
        print(f"  SOC address : {cfg['soc_url']}  (private: {', '.join(cfg['_resolved'])})")
        print(f"  computer id : {cfg['source_id']}")
        print(f"  heartbeat   : every {cfg['heartbeat_seconds']} s")
        print(f"  API key     : {mask(cfg['api_key'])}")
        print(f"  collectors  : {', '.join(enabled) if enabled else 'none (heartbeat only)'}")
        if "failed_logons" in enabled:
            ok, msg = security_log_access()
            print(f"  Security log: {'OK - ' if ok else 'PROBLEM - '}{msg}")
        if "firewall_log" in enabled:
            path = os.path.expandvars(cfg.get("firewall_log_path") or FW_DEFAULT_PATH)
            if os.path.exists(path):
                try:
                    with open(path, "rb") as fh:
                        fh.read(1)
                    print(f"  Firewall log: OK - {path} ({os.path.getsize(path)} bytes)")
                except OSError as e:
                    print(f"  Firewall log: PROBLEM - cannot read {path}: {e} (run as Administrator)")
            else:
                print(f"  Firewall log: not found yet ({path}). Turn on logging with firewall_logging.ps1 -Enable")
        return 0

    cfg_dir = os.path.dirname(os.path.abspath(a.config))
    log = make_logger(os.path.join(cfg_dir, "logs"), console=True)
    if not a.once and not acquire_single_instance(os.path.join(cfg_dir, "agent.lock")):
        log.error("another agent instance is already running; exiting")
        return 3
    sends = ["heartbeat"]
    if "failed_logons" in enabled:
        sends.append("failed Windows logons (time, user name tried, source IP)")
    if "firewall_log" in enabled:
        sends.append("blocked inbound connection attempts from the Windows Firewall log (IPs, port, size)")
    log.info("SOC agent %s started. Authorised, read-only monitoring of THIS computer as '%s'. Sends: %s. "
             "Destination: %s. Collects no files, passwords or packet contents.",
             AGENT_VERSION, cfg["source_id"], "; ".join(sends), cfg["soc_url"])
    stop = threading.Event()
    for sig in ("SIGINT", "SIGTERM", "SIGBREAK"):
        if hasattr(signal, sig):
            signal.signal(getattr(signal, sig), lambda *_: stop.set())
    collectors = build_collectors(cfg, log, StateFile(os.path.join(cfg_dir, "state.json")))
    rc = Agent(cfg, log, collectors=collectors).run(stop, once=a.once)
    log.info("SOC agent stopped")
    return rc


if __name__ == "__main__":
    sys.exit(main())
