import os, uuid, json, threading, urllib.request, sqlite3
from concurrent.futures import ThreadPoolExecutor
from collections import Counter, defaultdict
from flask import Blueprint, request, jsonify, send_file, render_template
from . import analyzer, ml

app = Blueprint("email", __name__, url_prefix="/api/email")
BASE = os.path.dirname(os.path.abspath(__file__))
UP, RES = os.path.join(BASE, "uploads"), os.path.join(BASE, "results")
os.makedirs(UP, exist_ok=True); os.makedirs(RES, exist_ok=True)
ALLOWED = {".pcap", ".pcapng", ".csv", ".json"}
MAGIC = {bytes.fromhex(h) for h in ("d4c3b2a1", "a1b2c3d4", "4d3cb2a1", "a1b23c4d", "0a0d0d0a")}
SEV = ["Critical", "High", "Medium", "Low", "Informational"]
JOBS = {}
POOL = ThreadPoolExecutor(max_workers=1)
LOCK = threading.Lock()
DB = os.path.join(BASE, "history.sqlite3")
def connect():
    c = sqlite3.connect(DB, timeout=15)
    c.execute("CREATE TABLE IF NOT EXISTS jobs (id TEXT PRIMARY KEY, data TEXT NOT NULL)")
    return c
def persist(jid):
    with connect() as c:
        c.execute("INSERT OR REPLACE INTO jobs VALUES (?,?)", (jid,json.dumps(JOBS[jid],default=str)))
        c.commit()
def restore(jid):
    if jid in JOBS: return JOBS[jid]
    with connect() as c:
        row = c.execute("SELECT data FROM jobs WHERE id=?",(jid,)).fetchone()
    return json.loads(row[0]) if row else None
@app.get("/history")
def history():
    with connect() as c:
        rows = c.execute("SELECT id,data FROM jobs ORDER BY rowid DESC").fetchall()
    return jsonify([dict(job_id=i, filename=j.get("filename"), status=j.get("status")) for i,d in rows for j in [json.loads(d)]])


def run(jid, path, name, ext):
    j = JOBS[jid]
    try:
        j.update(stage="Parsing dataset", progress=15)
        sessions, notes = analyzer.load(path, ext, lambda n: j.update(packets=n))
        j.update(stage="Applying security rules", progress=60)
        findings = analyzer.assess(sessions)
        j.update(stage="Running ML models", progress=80)
        with LOCK: meta, anote = ml.score(sessions)
        notes.append(anote)
        proto = defaultdict(lambda: {"sessions": 0, "packets": 0, "bytes": 0, "encrypted": 0, "plaintext": 0})
        for s in sessions:
            d = proto[s["protocol"]]; d["sessions"] += 1; d["packets"] += s.get("packets", 0); d["bytes"] += s.get("bytes", 0)
            if s.get("encrypted"): d["encrypted"] += 1
            elif s.get("encrypted") is False: d["plaintext"] += 1
        res = {"source": "UPLOADED DATASET (real analysis)", "filename": name, "file_type": ext, "notes": notes,
               "summary": {"sessions": len(sessions), "by_protocol": proto, "severity": {k: sum(f["severity"] == k for f in findings) for k in SEV},
                           "risk": dict(Counter(s.get("risk") for s in sessions)), "anomalies": sum(bool(s.get("anomaly")) for s in sessions)},
               "sessions": sessions, "findings": sorted(findings, key=lambda f: SEV.index(f["severity"])), "model": meta}
        json.dump(res, open(os.path.join(RES, jid + ".json"), "w"), default=str, indent=1)
        j.update(status="done", progress=100, stage="Complete", result=json.loads(json.dumps(res, default=str)))
    except Exception as e:
        j.update(status="error", error=f"Could not process dataset: {e}")
    finally:
        persist(jid)
        try: os.remove(path)
        except OSError: pass


@app.post("/upload")
def upload():
    f = request.files.get("file")
    if not f or not f.filename: return jsonify(error="No file provided"), 400
    ext = os.path.splitext(f.filename)[1].lower()
    if ext not in ALLOWED: return jsonify(error=f"Unsupported format {ext}. Use: {', '.join(sorted(ALLOWED))}"), 400
    jid = uuid.uuid4().hex[:12]; path = os.path.join(UP, jid + ext); f.save(path)
    size = os.path.getsize(path)
    if size == 0: os.remove(path); return jsonify(error="File is empty"), 400
    if ext in (".pcap", ".pcapng") and open(path, "rb").read(4) not in MAGIC:
        os.remove(path); return jsonify(error="File is not a valid PCAP/PCAPNG capture"), 400
    JOBS[jid] = {"status": "running", "progress": 5, "stage": "Queued", "filename": f.filename, "size": size, "packets": 0}
    POOL.submit(run, jid, path, f.filename, ext)
    return jsonify(job_id=jid, filename=f.filename, size=size)

@app.get("/job/<jid>")
def job(jid): return jsonify(restore(jid) or {"status": "error", "error": "Unknown job"})

@app.get("/download/<jid>")
def download(jid):
    p = os.path.join(RES, os.path.basename(jid) + ".json")
    return send_file(p, as_attachment=True, download_name=f"securemailscope_{jid}.json") if os.path.exists(p) else (jsonify(error="Not found"), 404)

@app.post("/explain/<jid>")
def explain(jid):
    j = restore(jid)
    if not j or j.get("status") != "done": return jsonify(error="No completed analysis"), 400
    seen, items = set(), []
    for f in j["result"]["findings"]:
        if f["name"] not in seen: seen.add(f["name"]); items.append(f)
    items = items[:8]; key = os.environ.get("ANTHROPIC_API_KEY")
    if key:
        try:
            prompt = "For each email-security finding, write a 2-sentence plain-English explanation for a non-expert plus the key action. Return ONLY JSON: {\"<name>\": \"<text>\"}.\n" + json.dumps([{"name": f["name"], "severity": f["severity"]} for f in items])
            req = urllib.request.Request("https://api.anthropic.com/v1/messages", method="POST",
                data=json.dumps({"model": "claude-sonnet-4-6", "max_tokens": 1500, "messages": [{"role": "user", "content": prompt}]}).encode(),
                headers={"x-api-key": key, "anthropic-version": "2023-06-01", "content-type": "application/json"})
            txt = json.load(urllib.request.urlopen(req, timeout=60))["content"][0]["text"].strip().strip("`").removeprefix("json").strip()
            return jsonify(source="LLM (Claude)", explanations=json.loads(txt))
        except Exception as e:
            err = f"LLM call failed ({e}); showing template text."
    else: err = "ANTHROPIC_API_KEY not set; showing built-in template text (not LLM-generated)."
    return jsonify(source="template", note=err, explanations={f["name"]: f"{f['explanation']} Action: {f['mitigation']}" for f in items})

@app.get("/model")
def model():
    with LOCK: return jsonify(ml.get_model()["meta"])

