"""
patch_device_name.py - adds the DEVICE NAME (and the user name tried) to two alert descriptions in engine.py.

    python patch_device_name.py

Safe: makes engine.py.bak first, changes exactly two text fragments, refuses to touch the file if
either fragment is not found exactly once, and checks the result still compiles (else restores the backup).
Run it again any time: if already patched, it says so and does nothing.
"""
import shutil
import sys

PATH = "engine.py"
CHANGES = [
    ('f"{n} failed login attempts from {ip} within "',
     'f"{n} failed login attempts from {ip} on {e[\'source_id\']} (user tried: {e[\'username\'] or \'unknown\'}) within "'),
    ('f"Suspicious network behaviour from {e[\'src_ip\']} to {e[\'dst_ip\']}:{e[\'port\']} "',
     'f"Suspicious network behaviour from {e[\'src_ip\']} to {e[\'dst_ip\']}:{e[\'port\']} on {e[\'source_id\']} "'),
]

raw = open(PATH, "rb").read().decode("utf-8")
crlf = "\r\n" in raw
text = raw.replace("\r\n", "\n")
todo = [(old, new) for old, new in CHANGES if old in text]
done = [new for old, new in CHANGES if new in text]
if len(done) == len(CHANGES):
    print("engine.py is already patched. Nothing to do.")
    sys.exit(0)
for old, new in CHANGES:
    if new not in text and text.count(old) != 1:
        print("STOPPED: expected text not found exactly once in engine.py, so nothing was changed.")
        print("Missing:", old)
        sys.exit(1)
shutil.copyfile(PATH, PATH + ".bak")
for old, new in CHANGES:
    text = text.replace(old, new)
try:
    compile(text, PATH, "exec")
except SyntaxError as e:
    print("STOPPED: the patched file would not compile (", e, "). engine.py was NOT changed.")
    sys.exit(1)
open(PATH, "wb").write((text.replace("\n", "\r\n") if crlf else text).encode("utf-8"))
print("Patched engine.py (backup saved as engine.py.bak). Restart the SOC to use it.")
