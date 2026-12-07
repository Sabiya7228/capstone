"""PCAP / CSV / JSON parsing, TLS + certificate extraction, and rule-based assessment."""
import csv, json, os, re, datetime as dt
PORTS = {25: "SMTP", 465: "SMTP", 587: "SMTP", 143: "IMAP", 993: "IMAP", 110: "POP3", 995: "POP3"}
IMPLICIT = {465, 993, 995}
VERS = {0x0300: "SSL 3.0", 0x0301: "TLS 1.0", 0x0302: "TLS 1.1", 0x0303: "TLS 1.2", 0x0304: "TLS 1.3"}
CIPHERS = {
 0x1301: "TLS_AES_128_GCM_SHA256", 0x1302: "TLS_AES_256_GCM_SHA384", 0x1303: "TLS_CHACHA20_POLY1305_SHA256",
 0xc02f: "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256", 0xc030: "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384",
 0xc02b: "TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256", 0xc02c: "TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384",
 0xcca8: "TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256", 0x009c: "TLS_RSA_WITH_AES_128_GCM_SHA256",
 0x009d: "TLS_RSA_WITH_AES_256_GCM_SHA384", 0x002f: "TLS_RSA_WITH_AES_128_CBC_SHA", 0x0035: "TLS_RSA_WITH_AES_256_CBC_SHA",
 0xc013: "TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA", 0xc014: "TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA",
 0x0033: "TLS_DHE_RSA_WITH_AES_128_CBC_SHA", 0x0039: "TLS_DHE_RSA_WITH_AES_256_CBC_SHA",
 0x000a: "TLS_RSA_WITH_3DES_EDE_CBC_SHA", 0x0005: "TLS_RSA_WITH_RC4_128_SHA", 0x0004: "TLS_RSA_WITH_RC4_128_MD5",
}

# ---- Configurable rules (override any key via rules.json next to this file) ----
RULES = {
 "deprecated_tls": {"SSL 2.0": "Critical", "SSL 3.0": "Critical", "TLS 1.0": "High", "TLS 1.1": "High"},
 "cleartext_session": "Critical", "cleartext_auth": "Critical", "starttls_failure": "High",
 "starttls_not_used": "Medium", "downgrade_sentinel": "Critical", "handshake_failure": "Medium",
 "weak_cipher": "High", "no_forward_secrecy": "Medium", "weak_key": "High", "weak_sig": "High",
 "expired_cert": "High", "self_signed": "Medium", "hostname_mismatch": "High", "chain_broken": "High",
 "min_rsa_bits": 2048, "min_ec_bits": 224, "weak_sig_algos": ["md2", "md5", "sha1"],
}
_rp = os.path.join(os.path.dirname(__file__), "rules.json")
if os.path.exists(_rp):
    RULES.update(json.load(open(_rp)))

TEXT = {  # key: (name, explanation, mitigation)
 "cleartext_session": ("Unencrypted email session", "No TLS handshake was observed, so message content and metadata are readable by anyone on the path.", "Require TLS (implicit TLS on 465/993/995 or mandatory STARTTLS) and disable plaintext listeners."),
 "cleartext_auth": ("Credentials sent in cleartext", "Authentication commands were seen before any encryption was active.", "Reject AUTH/LOGIN/USER/PASS until TLS is established; rotate exposed credentials."),
 "starttls_failure": ("STARTTLS negotiation failed", "A STARTTLS/STLS command was sent but no successful TLS handshake followed.", "Investigate the server TLS config and possible STARTTLS stripping; enforce TLS (e.g. MTA-STS, DANE)."),
 "starttls_not_used": ("STARTTLS offered but not used", "The server advertised STARTTLS yet the session stayed in plaintext, which can indicate a misconfigured client or a downgrade attack.", "Configure clients to require STARTTLS and servers to refuse plaintext AUTH."),
 "downgrade_sentinel": ("TLS downgrade sentinel in ServerHello", "The server random carries the RFC 8446 downgrade marker, meaning a newer version was supported but an older one was negotiated.", "Treat as a possible active downgrade attack; investigate the network path and disable legacy versions."),
 "handshake_failure": ("TLS handshake failure", "A fatal TLS alert or an incomplete handshake was observed.", "Check protocol/cipher compatibility and certificates on both ends."),
 "deprecated_tls": ("Deprecated TLS/SSL version", "This protocol version is deprecated (RFC 8996) and has known weaknesses.", "Allow only TLS 1.2 and TLS 1.3."),
 "tls12_info": ("TLS 1.2 negotiated", "TLS 1.2 is acceptable with AEAD+forward-secret ciphers, but TLS 1.3 offers stronger defaults.", "Enable TLS 1.3 where supported."),
 "weak_cipher": ("Weak cipher suite", "The negotiated suite uses a broken or weak primitive (RC4, 3DES, DES, MD5, export, NULL).", "Restrict suites to AES-GCM / ChaCha20-Poly1305 with ECDHE."),
 "no_forward_secrecy": ("No forward secrecy", "Static key exchange means a future key compromise can decrypt recorded traffic.", "Prefer ECDHE/DHE suites or TLS 1.3."),
 "weak_key": ("Weak public key length", "The certificate key is shorter than the configured minimum.", "Reissue with RSA >= 2048 (ideally 3072) or ECDSA P-256+."),
 "weak_sig": ("Weak certificate signature algorithm", "The certificate is signed with a collision-prone hash.", "Reissue using SHA-256 or stronger."),
 "expired_cert": ("Expired certificate", "The certificate validity period had ended at the time it was observed.", "Renew the certificate and automate renewal."),
 "self_signed": ("Self-signed certificate", "The certificate is not issued by a CA, so clients cannot authenticate the server.", "Use a certificate from a trusted CA."),
 "hostname_mismatch": ("Certificate hostname mismatch", "The SNI name does not match the certificate's CN/SAN entries.", "Issue a certificate covering the actual mail hostname."),
 "chain_broken": ("Invalid certificate chain", "Certificates in the chain do not sign one another.", "Serve the correct intermediate certificates in order."),
}

def describe_cipher(name):
    if not name: return {}
    if "_WITH_" in name: kx, rest = name[4:].split("_WITH_", 1)
    else: kx, rest = "ECDHE (TLS 1.3)", name[4:]
    aead = any(x in rest for x in ("GCM", "CHACHA", "CCM"))
    fs = kx.startswith(("ECDHE", "DHE")) or "TLS 1.3" in kx
    weak = any(x in rest or x in kx for x in ("RC4", "3DES", "DES_", "NULL", "EXPORT", "MD5", "anon"))
    p = rest.split("_")
    return {"kx": kx, "enc": "_".join(p[:-1]), "mac": "AEAD" if aead else p[-1], "forward_secrecy": fs,
            "cipher_strength": 0 if weak else 3 if aead else (2 if fs else 1)}

# ---------------- TLS parsing ----------------
def _records(buf):
    i, out = 0, []
    while i + 5 <= len(buf):
        t, v, l = buf[i], int.from_bytes(buf[i+1:i+3], "big"), int.from_bytes(buf[i+3:i+5], "big")
        if t not in (20, 21, 22, 23) or (v >> 8) != 3 or v > 0x0304 or l > 16640: break
        out.append((t, buf[i+5:i+5+l])); i += 5 + l
    return out

def _exts(e):
    i = 0
    while i + 4 <= len(e):
        t, l = int.from_bytes(e[i:i+2], "big"), int.from_bytes(e[i+2:i+4], "big")
        yield t, e[i+4:i+4+l]; i += 4 + l

def parse_direction(buf):
    st = buf.find(b"\x16\x03")
    if st < 0: return None
    hs, ccs, alerts = b"", False, []
    for t, p in _records(buf[st:]):
        if t == 22 and not ccs: hs += p
        elif t == 20: ccs = True
        elif t == 21 and len(p) == 2: alerts.append(tuple(p))
    r = {"alerts": alerts, "certs": [], "ch": None, "sh": None}
    i = 0
    try:
        while i + 4 <= len(hs):
            t, l = hs[i], int.from_bytes(hs[i+1:i+4], "big"); b = hs[i+4:i+4+l]; i += 4 + l
            if t == 1:
                ch = {"max": int.from_bytes(b[:2], "big")}
                j = 34; j += 1 + b[j]; cl = int.from_bytes(b[j:j+2], "big"); j += 2 + cl; j += 1 + b[j]
                el = int.from_bytes(b[j:j+2], "big")
                for et, ed in _exts(b[j+2:j+2+el]):
                    if et == 0 and len(ed) > 5: ch["sni"] = ed[5:].decode(errors="ignore")
                    if et == 43: ch["max"] = max([ch["max"]] + [v for v in (int.from_bytes(ed[k:k+2], "big") for k in range(1, len(ed), 2)) if v in VERS])
                r["ch"] = ch
            elif t == 2:
                rnd = b[2:34]; j = 34; j += 1 + b[j]
                sh = {"ver": int.from_bytes(b[:2], "big"), "cipher": int.from_bytes(b[j:j+2], "big"),
                      "sentinel": rnd[-8:] in (b"DOWNGRD\x01", b"DOWNGRD\x00")}
                j += 3; el = int.from_bytes(b[j:j+2], "big")
                for et, ed in _exts(b[j+2:j+2+el]):
                    if et == 43: sh["ver"] = int.from_bytes(ed[:2], "big")
                r["sh"] = sh
            elif t == 11:
                j = 3
                while j + 3 <= len(b):
                    cl = int.from_bytes(b[j:j+3], "big"); r["certs"].append(b[j+3:j+3+cl]); j += 3 + cl
    except (IndexError, ValueError):
        pass
    return r

# ---------------- Certificates ----------------
_ROOTS = None
def _roots(x509):
    import certifi

    global _ROOTS
    if _ROOTS is None:
        try: _ROOTS = x509.load_pem_x509_certificates(open(certifi.where(), "rb").read())
        except Exception: _ROOTS = []
    return _ROOTS

def _match(host, names):
    host = host.lower()
    for n in names:
        n = n.lower()
        if n == host or (n.startswith("*.") and host.split(".", 1)[-1] == n[2:] and "." in host): return True
    return False

def analyze_certs(ders, sni):
    if not ders:
        return []

    try:
        from cryptography import x509
        from cryptography.x509.oid import NameOID
        from cryptography.hazmat.primitives.asymmetric import rsa, ec, dsa
    except (ImportError, OSError) as exc:
        raise RuntimeError(
            "Certificate analysis could not load cryptography. Use a CSV or JSON dataset, "
            "or ask your Windows administrator to review the blocked dependency."
        ) from exc

    certs, out = [], []
    for d in ders:
        try: certs.append(x509.load_der_x509_certificate(d))
        except Exception: pass
    now = dt.datetime.now(dt.timezone.utc)
    for c in certs:
        pk = c.public_key()
        algo, bits = ("RSA", pk.key_size) if isinstance(pk, rsa.RSAPublicKey) else ("EC", pk.curve.key_size) if isinstance(pk, ec.EllipticCurvePublicKey) else ("DSA", pk.key_size) if isinstance(pk, dsa.DSAPublicKey) else (type(pk).__name__, None)
        try: sig = c.signature_hash_algorithm.name
        except Exception: sig = "unknown"
        na = getattr(c, "not_valid_after_utc", None) or c.not_valid_after.replace(tzinfo=dt.timezone.utc)
        nb = getattr(c, "not_valid_before_utc", None) or c.not_valid_before.replace(tzinfo=dt.timezone.utc)
        cn = c.subject.get_attributes_for_oid(NameOID.COMMON_NAME)
        try: sans = c.extensions.get_extension_for_class(x509.SubjectAlternativeName).value.get_values_for_type(x509.DNSName)
        except Exception: sans = []
        names = sans or [a.value for a in cn]
        out.append({"subject": c.subject.rfc4514_string(), "issuer": c.issuer.rfc4514_string(), "names": names,
                    "not_before": nb.isoformat(), "not_after": na.isoformat(), "expired": na < now,
                    "key_algo": algo, "key_bits": bits, "sig_algo": sig, "self_signed": c.subject == c.issuer,
                    "hostname_match": _match(sni, names) if sni else None, "chain_status": None})
    if certs:  # chain validation (leaf entry carries result)
        try:
            for a, b in zip(certs, certs[1:]): a.verify_directly_issued_by(b)
            top, st = certs[-1], "incomplete: top certificate's issuer not in trusted store or not sent (could not be validated)"
            if top.subject == top.issuer and len(certs) == 1: st = "self-signed"
            for r in _roots(x509):
                if r.subject == top.issuer:
                    try: top.verify_directly_issued_by(r); st = "valid: chains to a trusted root (signatures only; revocation not checked)"
                    except Exception: pass
                    break
        except Exception:
            st = "broken"
        out[0]["chain_status"] = st
    return out

# ---------------- Sessions from PCAP ----------------
def pcap_sessions(path, progress):
    try:
        from scapy.utils import PcapReader
        from scapy.packet import Raw
        from scapy.layers.inet import IP, TCP
        from scapy.layers.inet6 import IPv6
        import scapy.layers.l2  # Register Ethernet capture decoding.
    except (ImportError, OSError) as exc:
        raise RuntimeError(
            "Packet capture analysis could not load Scapy or one of its dependencies. "
            "Use CSV or JSON, or ask your Windows administrator to review the blocked dependency."
        ) from exc

    flows, n = {}, 0
    pr = PcapReader(path)
    try:
        for p in pr:
            n += 1
            if n % 2000 == 0: progress(n)
            if TCP not in p: continue
            ip = p[IP] if IP in p else p[IPv6] if IPv6 in p else None
            if ip is None: continue
            t = p[TCP]
            if t.dport in PORTS: key, c2s = ((ip.src, t.sport), (ip.dst, t.dport)), True
            elif t.sport in PORTS: key, c2s = ((ip.dst, t.dport), (ip.src, t.sport)), False
            else: continue
            ts = float(p.time)
            f = flows.setdefault(key, {"first": ts, "last": ts, "pk": 0, "by": 0, "syn": 0, "synack": 0, "fin": 0, "rst": 0, "c": bytearray(), "s": bytearray()})
            f["last"] = ts; f["pk"] += 1; f["by"] += len(p)
            fl = int(t.flags)
            if fl & 2: f["synack" if fl & 16 else "syn"] += 1
            f["fin"] += bool(fl & 1); f["rst"] += bool(fl & 4)
            if Raw in p:
                buf = f["c" if c2s else "s"]
                if len(buf) < 400000: buf += bytes(p[Raw].load)
    finally:
        pr.close()
    progress(n)
    return [_build(i, k, f) for i, (k, f) in enumerate(sorted(flows.items(), key=lambda kv: kv[1]["first"]))], n

def _build(i, key, f):
    (cip, cp), (sip, sp) = key
    status = "reset (RST)" if f["rst"] else "established" if f["syn"] and f["synack"] else "no SYN-ACK seen (failed/filtered)" if f["syn"] else "mid-stream (capture began after handshake)"
    if f["fin"] and status == "established": status += ", closed (FIN)"
    s = {"id": i, "protocol": PORTS[sp], "src_ip": cip, "src_port": cp, "dst_ip": sip, "dst_port": sp,
         "timestamp": dt.datetime.fromtimestamp(f["first"], dt.timezone.utc).isoformat(), "duration": round(f["last"] - f["first"], 3),
         "tcp_status": status, "packets": f["pk"], "bytes": f["by"], "certs": []}
    c, sv = bytes(f["c"]), bytes(f["s"])
    ci, si = c.find(b"\x16\x03"), sv.find(b"\x16\x03")
    pc, ps = (c[:ci] if ci >= 0 else c), (sv[:si] if si >= 0 else sv)
    cmd = bool(re.search(rb"(?im)^(?:\S+\s+)?(STARTTLS|STLS)\s*$", pc))
    cd, sd = parse_direction(c), parse_direction(sv)
    sh = sd and sd["sh"]; ch = cd and cd["ch"]
    alerts = (cd["alerts"] if cd else []) + (sd["alerts"] if sd else [])
    s["tls_mode"] = "implicit" if sp in IMPLICIT else "starttls" if cmd else "none"
    s["starttls_cmd"] = cmd
    s["starttls_offered"] = bool(re.search(rb"(?i)\b(STARTTLS|STLS)\b", ps))
    s["cleartext_auth"] = bool(re.search(rb"(?im)^(?:\S+\s+)?(AUTH\s+(PLAIN|LOGIN)|LOGIN\s|USER\s|PASS\s)", pc))
    s["encrypted"] = bool(sh)
    s["starttls_result"] = ("success (TLS handshake verified)" if sh else "failed") if cmd else None
    s["handshake_failure"] = any(a[0] == 2 for a in alerts) or (bool(ch) and not sh)
    if cmd and not sh: s["starttls_result"] = "failed"
    s["tls_version"] = s["cipher_suite"] = s["sni"] = None
    if ch:
        s["sni"] = ch.get("sni"); s["client_max_version"] = VERS.get(ch["max"])
    if sh:
        s["tls_version"] = VERS.get(sh["ver"], hex(sh["ver"]))
        s["cipher_suite"] = CIPHERS.get(sh["cipher"], f"UNKNOWN_0x{sh['cipher']:04x}")
        s.update(describe_cipher(s["cipher_suite"]) if s["cipher_suite"] in CIPHERS.values() else {})
        s["downgrade_sentinel"] = sh["sentinel"]
        s["certs"] = analyze_certs(sd["certs"], s["sni"])
        s["certs_note"] = None if s["certs"] else ("TLS 1.3: certificate is encrypted and not observable" if s["tls_version"] == "TLS 1.3" else "no certificate observed in capture")
    return s

# ---------------- CSV / JSON ----------------
def _ver(v):
    if v in (None, ""): return None
    m = re.search(r"(\d\.\d)", str(v)); sv = str(v).lower()
    if "ssl" in sv and "3" in sv: return "SSL 3.0"
    return "TLS " + m.group(1) if m else str(v)

def _bool(v):
    if v is None or v == "": return None
    return str(v).strip().lower() in ("1", "true", "yes", "y", "success")

def _num(v):
    try: return float(v)
    except (TypeError, ValueError): return None

def table_sessions(rows):
    out = []
    for i, r in enumerate(rows):
        r = {str(k).strip().lower(): v for k, v in r.items()}
        proto = str(r.get("protocol") or "").upper() or PORTS.get(int(_num(r.get("dst_port")) or 0))
        s = {"id": i, "protocol": proto or "UNKNOWN", "src_ip": r.get("src_ip"), "dst_ip": r.get("dst_ip"),
             "src_port": r.get("src_port"), "dst_port": r.get("dst_port"), "timestamp": r.get("timestamp"),
             "duration": _num(r.get("duration")) or 0, "packets": int(_num(r.get("packets")) or 0), "bytes": int(_num(r.get("bytes")) or 0),
             "tcp_status": r.get("tcp_status"), "tls_version": _ver(r.get("tls_version")), "cipher_suite": r.get("cipher_suite") or None,
             "encrypted": _bool(r.get("encrypted")), "starttls_cmd": bool(_bool(r.get("starttls_cmd"))),
             "starttls_result": r.get("starttls_result") or None, "handshake_failure": bool(_bool(r.get("handshake_failure"))),
             "cleartext_auth": bool(_bool(r.get("cleartext_auth"))), "certs": [], "tls_mode": None}
        if s["encrypted"] is None and s["tls_version"]: s["encrypted"] = True
        if s["cipher_suite"]: s.update(describe_cipher(s["cipher_suite"]))
        if any(r.get(k) for k in ("cert_not_after", "key_bits", "sig_algo", "cert_subject")):
            na = r.get("cert_not_after"); exp = None
            try: exp = dt.datetime.fromisoformat(str(na).replace("Z", "+00:00")); exp = exp.replace(tzinfo=exp.tzinfo or dt.timezone.utc) < dt.datetime.now(dt.timezone.utc)
            except Exception: pass
            s["certs"] = [{"subject": r.get("cert_subject"), "issuer": r.get("cert_issuer"), "not_after": na, "expired": exp,
                           "key_algo": r.get("key_algo"), "key_bits": int(_num(r.get("key_bits")) or 0) or None, "sig_algo": str(r.get("sig_algo") or "").lower() or None,
                           "self_signed": _bool(r.get("self_signed")), "hostname_match": None, "chain_status": None}]
        out.append(s)
    return out

def load(path, ext, progress):
    notes = []
    if ext in (".pcap", ".pcapng"):
        sessions, n = pcap_sessions(path, progress)
        notes += [f"{n} packets read; {len(sessions)} email TCP sessions on ports {sorted(PORTS)}.",
                  "Stream reassembly is arrival-order (no retransmission/reordering handling); TLS 1.3 certificates are encrypted and cannot be inspected."]
        return sessions, notes
    if ext == ".csv": rows = list(csv.DictReader(open(path, newline="", encoding="utf-8-sig")))
    else:
        d = json.load(open(path, encoding="utf-8")); rows = d if isinstance(d, list) else d.get("sessions", [])
    notes.append("Tabular dataset: fields not present in the file are treated as unknown, not assumed.")
    return table_sessions(rows), notes

# ---------------- Rule engine ----------------
def assess(sessions):
    R, out = RULES, []
    for s in sessions:
        def F(key, ev, sev=None):
            n, e, m = TEXT[key]
            out.append({"session_id": s["id"], "protocol": s["protocol"], "name": n, "severity": sev or R[key], "evidence": ev, "explanation": e, "mitigation": m, "rule": key})
        where = f"{s.get('src_ip')}:{s.get('src_port')} -> {s.get('dst_ip')}:{s.get('dst_port')}"
        v = s.get("tls_version")
        if s.get("encrypted") is False: F("cleartext_session", f"{where}: no TLS handshake observed")
        if s.get("cleartext_auth"): F("cleartext_auth", f"{where}: AUTH/LOGIN/USER/PASS seen before encryption")
        if s.get("starttls_cmd") and str(s.get("starttls_result") or "").startswith("fail"): F("starttls_failure", f"{where}: STARTTLS sent, no ServerHello followed")
        if s.get("starttls_offered") and not s.get("starttls_cmd") and s.get("encrypted") is False: F("starttls_not_used", f"{where}: server advertised STARTTLS/STLS; client stayed in plaintext")
        if s.get("downgrade_sentinel"): F("downgrade_sentinel", f"{where}: ServerHello random ends with DOWNGRD marker")
        if s.get("handshake_failure"): F("handshake_failure", f"{where}: fatal alert or ClientHello without ServerHello")
        if v in R["deprecated_tls"]: F("deprecated_tls", f"{where}: negotiated {v}", R["deprecated_tls"][v])
        elif v == "TLS 1.2": F("tls12_info", f"{where}: negotiated TLS 1.2", "Informational")
        if s.get("cipher_strength") == 0: F("weak_cipher", f"{where}: {s.get('cipher_suite')}")
        elif s.get("forward_secrecy") is False: F("no_forward_secrecy", f"{where}: {s.get('cipher_suite')}")
        for k, c in enumerate(s.get("certs", [])):
            who = (c.get("subject") or "?")[:80]
            if c.get("expired"): F("expired_cert", f"{who} expired {c.get('not_after')}")
            bits, alg = c.get("key_bits"), c.get("key_algo")
            if bits and ((alg == "RSA" and bits < R["min_rsa_bits"]) or (alg == "EC" and bits < R["min_ec_bits"])): F("weak_key", f"{who}: {alg} {bits}-bit")
            if (c.get("sig_algo") or "") in R["weak_sig_algos"] and not (c.get("self_signed") and k > 0): F("weak_sig", f"{who}: signed with {c['sig_algo']}")
            if k == 0:
                if c.get("self_signed"): F("self_signed", f"{who}")
                if c.get("hostname_match") is False: F("hostname_mismatch", f"SNI '{s.get('sni')}' not in {c.get('names')}")
                if c.get("chain_status") == "broken": F("chain_broken", f"{who}")
    return out
