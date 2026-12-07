"""
demo_fail_logins.py - makes REAL failed Windows logon attempts on THIS computer, for the SOC demo.

WHY IT IS SAFE
  * The user name MUST start with "soc-demo-" and must NOT be an existing account on this computer.
    A non-existent account cannot be locked out, and your real account is never touched.
  * It uses a deliberately wrong password and never reads or stores any real password.
  * It only talks to this computer's own Windows logon service (local logon check). No network traffic.

Windows records each failure in the Security log as event 4625 (if "Audit Logon: Failure" is on),
which the SOC agent then reads and reports.

    python demo_fail_logins.py --count 12            (asks you to type YES)
    python demo_fail_logins.py --count 12 --yes
"""
import argparse
import os
import re
import subprocess
import sys
import time

DEFAULT_USER = "soc-demo-fake"
NAME_RE = re.compile(r"^soc-demo-[a-z0-9]{1,16}$")


def user_exists(name):
    """True if `name` is an existing local account (`net user` exits 0 only for existing accounts)."""
    r = subprocess.run(["net", "user", name], capture_output=True)
    return r.returncode == 0


def validate_username(name, exists=user_exists):
    """Return None if the name is safe to use, else a text explaining why not."""
    if not NAME_RE.match(name or ""):
        return "the user name must look like 'soc-demo-xxxx' (lowercase letters/digits only)"
    if exists(name):
        return f"'{name}' is an existing account on this computer. Choose a name that does not exist."
    return None


def one_failed_logon(name):
    """One real failed logon check against the local machine with a wrong password. Returns True if it FAILED (as expected)."""
    import ctypes
    from ctypes import wintypes
    advapi32 = ctypes.WinDLL("advapi32", use_last_error=True)
    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    token = wintypes.HANDLE()
    ok = advapi32.LogonUserW(name, ".", "not-the-password-demo", 3, 0, ctypes.byref(token))   # 3 = network logon
    if ok:
        kernel32.CloseHandle(token)
    return not ok


def main(argv=None):
    ap = argparse.ArgumentParser(description="Make real failed Windows logons for a NON-EXISTENT demo account.")
    ap.add_argument("--count", type=int, default=12, help="number of failed attempts (1-60, default 12)")
    ap.add_argument("--delay", type=float, default=0.5, help="seconds between attempts (default 0.5)")
    ap.add_argument("--user", default=DEFAULT_USER)
    ap.add_argument("--yes", action="store_true", help="do not ask for confirmation")
    a = ap.parse_args(argv)
    if os.name != "nt":
        print("This tool only works on Windows.")
        return 2
    if not 1 <= a.count <= 60:
        print("--count must be between 1 and 60.")
        return 2
    problem = validate_username(a.user)
    if problem:
        print("REFUSED:", problem)
        return 2
    print(f"This will make {a.count} failed Windows logon attempts for the NON-EXISTENT account '{a.user}' on THIS computer.")
    print("No real account is touched and nothing can be locked out.")
    if not a.yes and input("Type YES to continue: ").strip() != "YES":
        print("Cancelled.")
        return 1
    failed = 0
    for i in range(a.count):
        failed += one_failed_logon(a.user)
        time.sleep(a.delay)
    print(f"Done. {failed}/{a.count} attempts failed as expected. Windows logs them as event 4625.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
