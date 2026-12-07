"""
demo_scan.py - a small, LIMITED TCP port scan for the SOC demo. Use ONLY on your own authorised laptop.

SAFETY LIMITS (enforced in code)
  * The target must be a PRIVATE LAN address (10.x, 172.16-31.x, 192.168.x). Public IPs are refused.
  * Loopback (127.x) is refused: it would never reach the firewall log.
  * At most 1024 ports, default 1-200. Connect-only probes, no exploits, no data sent.
  * Needs your confirmation (type YES) unless --yes is given.

What you should see: the target's Windows Firewall blocks and logs these probes; the SOC agent on the
target reports them; the SOC's ML model flags a port scan. This is a real scan of a real device,
but it only reaches the target's closed ports and sends nothing but connection attempts.

    python demo_scan.py --target 192.168.29.90
    python demo_scan.py --target 192.168.29.90 --ports 1-300 --yes
"""
import argparse
import ipaddress
import socket
import sys
from concurrent.futures import ThreadPoolExecutor

MAX_PORTS = 1024


def check_target(text):
    """Return None if the target is acceptable, else a text explaining why not."""
    try:
        ip = ipaddress.ip_address(text)
    except ValueError:
        return "the target must be an IP address such as 192.168.29.90"
    if ip.version != 4:
        return "only IPv4 targets are allowed"
    if ip.is_loopback or ip.is_unspecified or ip.is_multicast or ip.is_link_local:
        return "loopback / special addresses are not allowed"
    if not ip.is_private:
        return "REFUSED: that is not a private LAN address. This tool never scans public IPs."
    return None


def parse_ports(text):
    ports = set()
    for part in text.split(","):
        part = part.strip()
        if "-" in part:
            lo, hi = part.split("-", 1)
            ports.update(range(int(lo), int(hi) + 1))
        elif part:
            ports.add(int(part))
    if not ports or min(ports) < 1 or max(ports) > 65535:
        raise ValueError("ports must be between 1 and 65535")
    if len(ports) > MAX_PORTS:
        raise ValueError(f"at most {MAX_PORTS} ports are allowed")
    return sorted(ports)


def probe(target, port, timeout):
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.settimeout(timeout)
    try:
        return s.connect_ex((target, port)) == 0          # True = port open
    except OSError:
        return False
    finally:
        s.close()


def main(argv=None):
    ap = argparse.ArgumentParser(description="Limited TCP connect scan of YOUR OWN private-LAN device.")
    ap.add_argument("--target", required=True)
    ap.add_argument("--ports", default="1-200")
    ap.add_argument("--timeout", type=float, default=0.4)
    ap.add_argument("--yes", action="store_true")
    a = ap.parse_args(argv)
    problem = check_target(a.target)
    if problem:
        print("REFUSED:", problem)
        return 2
    try:
        ports = parse_ports(a.ports)
    except ValueError as e:
        print("REFUSED:", e)
        return 2
    print(f"This will try to connect to {len(ports)} TCP ports on {a.target} (a port scan).")
    print("Only do this to a laptop you own or are authorised to test.")
    if not a.yes and input("Type YES to continue: ").strip() != "YES":
        print("Cancelled.")
        return 1
    with ThreadPoolExecutor(max_workers=50) as pool:
        opened = [p for p, ok in zip(ports, pool.map(lambda p: probe(a.target, p, a.timeout), ports)) if ok]
    print(f"Done. {len(ports)} ports probed; open ports found: {opened or 'none'}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
