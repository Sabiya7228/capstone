"""
tests/check_collector.py - offline checks for the failed-logon and firewall-log collectors and the demo tools' safety rules.

    python tests/check_collector.py

Uses sample data in the exact Windows formats (no real Windows log is read, nothing is changed).
"""
import json
import logging
import os
import sys
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "agent"))
import soc_agent as A            # noqa: E402
import demo_fail_logins as DF    # noqa: E402
import demo_scan as DS           # noqa: E402
import demo_fake_firewall_log as DFW  # noqa: E402

results = []


def check(name, ok):
    results.append(bool(ok))
    print(f"  [{'PASS' if ok else 'FAIL'}] {name}")


tmp = tempfile.mkdtemp(prefix="collector_test_")
log = A.make_logger(os.path.join(tmp, "logs"), console=False)
CFG = {"soc_url": "http://127.0.0.1:5000", "api_key": "k", "source_id": "laptop-2", "heartbeat_seconds": 15,
       "source_type": "endpoint", "collectors": {"failed_logons": True, "firewall_log": True}}


def ev(rid, user="soc-demo-fake", ip="-", eid="4625", t="2026-12-06T07:30:11.1234567Z"):
    return (f'<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event"><System>'
            f'<Provider Name="Microsoft-Windows-Security-Auditing"/><EventID>{eid}</EventID>'
            f'<TimeCreated SystemTime="{t}"/><EventRecordID>{rid}</EventRecordID><Channel>Security</Channel>'
            f'<Computer>LAPTOP-TEST</Computer></System><EventData>'
            f'<Data Name="SubjectUserName">LAPTOP-TEST$</Data><Data Name="TargetUserName">{user}</Data>'
            f'<Data Name="Status">0xc000006d</Data><Data Name="LogonType">3</Data>'
            f'<Data Name="WorkstationName">PC</Data><Data Name="IpAddress">{ip}</Data><Data Name="IpPort">-</Data>'
            f'</EventData></Event>')


print("Failed-logon parsing and privacy")
recs = A.parse_4625(ev(100) + "\r\n" + ev(101, user="bob", ip="192.168.29.77") + ev(102, eid="4624"))
check("parses 4625 events and ignores other event ids", [r["rid"] for r in recs] == [100, 101])
check("user name, IP and time are extracted", recs[1]["user"] == "bob" and recs[1]["ip"] == "192.168.29.77"
      and recs[0]["time"].startswith("2026-12-06T07:30:11"))
check("garbage or empty output is handled without crashing", A.parse_4625("not xml <<") == [] and A.parse_4625("") == [])
own = "192.168.29.85"
m = lambda ip, user="u": A.to_login_event({"rid": 1, "time": "2026-12-06T07:30:11.1234567Z", "user": user, "ip": ip}, "laptop-2", own)
check("local attempt ('-') is labelled with this laptop's own LAN IP", m("-")["src_ip"] == own)
check("::1 and 127.0.0.1 are also local", m("::1")["src_ip"] == own and m("127.0.0.1")["src_ip"] == own)
check("a real remote IP is kept (also IPv4-mapped IPv6)", m("192.168.29.50")["src_ip"] == "192.168.29.50"
      and m("::ffff:192.168.29.50")["src_ip"] == "192.168.29.50")
check("a nonsense IP falls back to the local label", m("not-an-ip")["src_ip"] == own)
check("empty or '-' user name becomes 'unknown'", m("-", "")["username"] == "unknown" and m("-", "-")["username"] == "unknown")
check("timestamp keeps UTC 'Z' and at most 6 fractional digits", m("-")["timestamp"] == "2026-12-06T07:30:11.123456Z")
sent = A.public_event(m("-"))
check("ONLY time, user name tried, source IP, status, type and computer are sent (no password or other fields)",
      set(sent) == {"event_type", "source_id", "timestamp", "src_ip", "username", "login_status"})

print("Failed-logon collector behaviour")
def make_runner(pages):
    calls = []
    def runner(args):
        calls.append(args)
        return pages.pop(0) if pages else ""
    runner.calls = calls
    return runner

st = A.StateFile(os.path.join(tmp, "s1.json"))
r1 = make_runner([ev(500), "", ev(501, user="a") + ev(502, user="b"), ""])      # newest=500, then nothing, then 2 new
c = A.FailedLogonCollector(CFG, log, st, runner=r1, own_ip=own)
check("first run reads NO history: it starts from the newest record", c.poll() == [] and c.cursor == 500)
new = c.poll()
check("second poll returns only the 2 new events", [e["username"] for e in new] == ["a", "b"])
check("the query asks only for records after the cursor", "EventRecordID>500" in r1.calls[-1][1] or any("EventRecordID>500" in x for x in r1.calls[-1]))
check("nothing is saved as 'done' until the SOC accepts it", c.committed == 500 and st.get("failed_logons_committed") == 500)

class Sink:
    def __init__(self, ok): self.ok, self.sent = ok, []
    def post(self, events):
        self.sent.append(events)
        return (True, "ok") if self.ok else (False, "unreachable: down")
ag_fail = A.Agent(CFG, log, sender=Sink(False), collectors=[A.FailedLogonCollector(CFG, log, A.StateFile(os.path.join(tmp, "s2.json")), runner=make_runner([ev(10), ev(11, user="x")]), own_ip=own)])
ag_fail.tick(now=0.0); ag_fail.tick(now=10.0)
check("SOC down: events are kept in the queue and the checkpoint does NOT move",
      len(ag_fail.queue) == 1 and ag_fail.collectors[0].committed == 10)
sink = Sink(True); ag_fail.sender = sink; ag_fail.tick(now=20.0)
check("SOC back: the waiting event is delivered and the checkpoint moves", ag_fail.collectors[0].committed == 11
      and any(e.get("username") == "x" for e in sink.sent[-1]))
st3 = A.StateFile(os.path.join(tmp, "s2.json"))
check("after a restart the saved checkpoint is used (no history re-read, none skipped)",
      A.FailedLogonCollector(CFG, log, st3, runner=make_runner([]), own_ip=own).cursor == 11)

def denied(args): raise A.AccessDenied()
cd = A.FailedLogonCollector(CFG, log, A.StateFile(os.path.join(tmp, "s4.json")), runner=denied, own_ip=own)
agd = A.Agent(CFG, log, sender=Sink(True), collectors=[cd])
check("access denied: no crash, heartbeat still goes out", agd.tick(now=0.0) is True and cd.poll() == [])
pages = [ev(i) for i in range(1, 201)]
big = "".join(pages)
cb = A.FailedLogonCollector(CFG, log, A.StateFile(os.path.join(tmp, "s5.json")), runner=make_runner(["", big, ev(300)]), own_ip=own)
got = cb.poll()
check("more than one page (200 + 1) is read in one poll", len(got) == 201)

print("Firewall-log parsing (noise is ignored)")
cols = {n: i for i, n in enumerate(A.FW_STD_FIELDS)}
L = lambda **k: DFW.line(k.get("src", "192.168.29.200"), k.get("dst", "192.168.29.85"), k.get("port", 4444),
                         k.get("proto", "TCP"), k.get("size", 44), k.get("action", "DROP"), k.get("path", "RECEIVE"))
ok_rec = A.parse_firewall_line(L(), cols)
check("a blocked inbound TCP probe becomes one record with IPs, port, size",
      ok_rec and ok_rec["src"] == "192.168.29.200" and ok_rec["port"] == 4444 and ok_rec["size"] == 44 and ok_rec["proto"] == "TCP")
check("allowed traffic and outbound traffic are ignored", A.parse_firewall_line(L(action="ALLOW"), cols) is None
      and A.parse_firewall_line(L(path="SEND"), cols) is None)
check("broadcast, multicast and chatty UDP noise are ignored",
      A.parse_firewall_line(L(dst="255.255.255.255"), cols) is None and A.parse_firewall_line(L(dst="224.0.0.251", proto="UDP", port=5353), cols) is None
      and A.parse_firewall_line(L(proto="UDP", port=1900), cols) is None and A.parse_firewall_line(L(dst="192.168.29.255"), cols) is None)
check("ICMP, IPv6, header and garbage lines are ignored", A.parse_firewall_line(L(proto="ICMP"), cols) is None
      and A.parse_firewall_line("#Fields: date time", cols) is None and A.parse_firewall_line("garbage", cols) is None
      and A.parse_firewall_line(L(src="fe80::1"), cols) is None)

print("Firewall-log collector behaviour")
fw = os.path.join(tmp, "pfw.log")
cfg_fw = dict(CFG, firewall_log_path=fw)
cf = A.FirewallLogCollector(cfg_fw, log, A.StateFile(os.path.join(tmp, "s6.json")))
check("log file missing: no crash, nothing returned", cf.poll() == [])
DFW.main(["--out", fw, "--quiet"])
first = cf.poll()
check("a log created after the agent started is read from its beginning (the 2 real inbound drops)", len(first) == 2)
DFW.main(["--out", fw, "--scan"])
scan = cf.poll()
check("a 40-probe scan becomes 40 network events from one IP to 40 different ports",
      len(scan) == 40 and len({e["src_ip"] for e in scan}) == 1 and len({e["port"] for e in scan}) == 40)
check("network events carry only IPs, port, protocol, size (no timestamp, no payload)",
      set(A.public_event(scan[0])) == {"event_type", "source_id", "src_ip", "dst_ip", "protocol", "port", "bytes_transferred"})
check("nothing is read twice", cf.poll() == [])
cf2 = A.FirewallLogCollector(cfg_fw, log, A.StateFile(os.path.join(tmp, "s7.json")))
check("a collector started on an existing log starts from NOW (no history)", cf2.poll() == [] and cf2.cursor == os.path.getsize(fw))
with open(fw, "ab") as fh:
    fh.write(L(port=22).encode() + b"\r\n" + L(port=23).encode()[:30])     # one full line, one half-written line
check("a half-written last line is not read until it is complete", len(cf2.poll()) == 1)
open(fw, "wb").write(b"")
check("a rotated/cleared log is handled (cursor resets)", cf2.poll() == [] and cf2.cursor == 0)
big_log = os.path.join(tmp, "big.log")
open(big_log, "w").write("\n".join(L(port=1000 + i) for i in range(700)) + "\n")
cbg = A.FirewallLogCollector(dict(CFG, firewall_log_path=big_log), log, A.StateFile(os.path.join(tmp, "s8.json")))
cbg.cursor = 0; cbg.committed = 0
a1, a2 = cbg.poll(), cbg.poll()
check("a flood is read in capped chunks (500 + 200), nothing lost", (len(a1), len(a2)) == (500, 200))

print("Config rules for collectors")
def cfg_try(**over):
    p = os.path.join(tmp, "c.json")
    json.dump({"soc_url": "http://127.0.0.1:5000", "api_key": "k", "source_id": "x", **over}, open(p, "w"))
    try:
        return A.load_config(p)
    except A.ConfigError:
        return None
check("known collectors load", cfg_try(collectors={"failed_logons": True, "firewall_log": True}) is not None)
check("unknown collector name is rejected", cfg_try(collectors={"keylogger": True}) is None)
check("non-boolean collector value is rejected", cfg_try(collectors={"failed_logons": "yes"}) is None)
check("collectors default to none (heartbeat only)", cfg_try()["collectors"] == {})

print("Demo-tool safety rules")
check("fake-login tool only accepts 'soc-demo-...' names that do not exist",
      DF.validate_username("soc-demo-fake", lambda n: False) is None and DF.validate_username("administrator", lambda n: False)
      and DF.validate_username("soc-demo-fake", lambda n: True) and DF.validate_username("riswa", lambda n: False))
check("scanner refuses public, loopback and non-IP targets",
      DS.check_target("8.8.8.8") and DS.check_target("127.0.0.1") and DS.check_target("example.com") and DS.check_target("1.1.1.1"))
check("scanner accepts private LAN targets", DS.check_target("192.168.29.90") is None and DS.check_target("172.20.10.5") is None and DS.check_target("10.1.2.3") is None)
try:
    DS.parse_ports("1-5000"); too_many = False
except ValueError:
    too_many = True
check("scanner refuses more than 1024 ports", too_many and len(DS.parse_ports("1-200")) == 200)
check("fake-log tool refuses to write into the real Windows firewall log",
      DFW.main(["--out", r"C:\Windows\System32\LogFiles\Firewall\pfirewall.log", "--scan"]) == 2)

print("Privacy of the agent log")
for h in log.handlers:
    h.flush()
text = open(os.path.join(tmp, "logs", "agent.log"), encoding="utf-8").read()
check("the agent log contains no user names or IP addresses", "soc-demo-fake" not in text and "192.168.29.200" not in text and "bob" not in text)

logging.shutdown()
print(f"\n{sum(results)}/{len(results)} checks passed.")
sys.exit(0 if all(results) else 1)
