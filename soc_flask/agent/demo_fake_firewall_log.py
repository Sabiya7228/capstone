"""
demo_fake_firewall_log.py - TEST AID ONLY. Writes SYNTHETIC lines in the Windows Firewall log format
into a file of YOUR choice, so the whole chain (agent -> SOC -> ML -> dashboard) can be tested on one laptop.

THESE ARE NOT REAL NETWORK EVENTS. It refuses to write into the real Windows firewall log.

    python demo_fake_firewall_log.py --out C:\\Temp\\fake_pfirewall.log --scan      (40 probes from one IP to 40 ports)
    python demo_fake_firewall_log.py --out C:\\Temp\\fake_pfirewall.log --quiet     (a few harmless blocked packets)
Then set "firewall_log_path" in a test agent config to that file.
"""
import argparse
import os
import random
import sys
from datetime import datetime

HEADER = ["#Version: 1.5", "#Software: Microsoft Windows Firewall", "#Time Format: Local",
          "#Fields: date time action protocol src-ip dst-ip src-port dst-port size tcpflags tcpsyn tcpack tcpwin icmptype icmpcode info path", ""]


def line(src, dst, port, proto="TCP", size=44, action="DROP", path="RECEIVE"):
    now = datetime.now()
    flags, syn = ("S", "1000000") if proto == "TCP" else ("-", "-")
    sport = random.randint(40000, 60000)
    return (f"{now:%Y-%m-%d %H:%M:%S} {action} {proto} {src} {dst} {sport} {port} {size} {flags} {syn} 0 "
            f"{8192 if proto == 'TCP' else '-'} - - - {path}")


def real_log_path(path):
    p = os.path.abspath(path).lower().replace("/", "\\")
    return p.endswith("pfirewall.log") or "\\logfiles\\firewall\\" in p


def main(argv=None):
    ap = argparse.ArgumentParser(description="Write SYNTHETIC firewall-log lines for testing.")
    ap.add_argument("--out", required=True)
    ap.add_argument("--src", default="192.168.29.200", help="pretend attacker IP (default 192.168.29.200)")
    ap.add_argument("--dst", default="192.168.29.85", help="pretend victim IP (default 192.168.29.85)")
    g = ap.add_mutually_exclusive_group(required=True)
    g.add_argument("--scan", action="store_true", help="40 blocked probes from one IP to 40 different ports")
    g.add_argument("--quiet", action="store_true", help="3 harmless blocked packets plus some broadcast noise")
    a = ap.parse_args(argv)
    if real_log_path(a.out):
        print("REFUSED: this would write fake lines into the real Windows firewall log.")
        return 2
    lines = []
    if not os.path.exists(a.out):
        lines += HEADER
    if a.scan:
        for port in random.sample(range(1, 1025), 40):
            lines.append(line(a.src, a.dst, port))
    else:
        lines += [line(a.src, a.dst, 445, size=52), line("192.168.29.1", a.dst, 5353, "UDP", 90),
                  line("192.168.29.50", "255.255.255.255", 1900, "UDP", 200), line("192.168.29.7", a.dst, 139, size=52)]
    with open(a.out, "a", encoding="ascii", newline="\r\n") as fh:
        fh.write("\n".join(lines) + "\n")
    print(f"Wrote {len(lines)} SYNTHETIC line(s) to {a.out}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
