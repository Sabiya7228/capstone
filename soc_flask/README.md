# SentinelSOC - SOC Monitoring Prototype (SOC module only)

A working Security Operations Center prototype: security events go in, a hybrid ML + rule engine
analyses each one the moment it arrives, alerts are ranked Critical / Moderate / Low, serious attackers
are blocked automatically (simulated), and everything shows on the dashboard.

**Scope:** this project is the SOC module only. The Email Security / PCAP Analysis / Certificates & TLS
screens are UI layout that belongs to a teammate's separate module. They are labelled "teammate's module"
and have NO backend here (the backend contains no email code at all).

## Run it in VS Code (Windows)

1. Install Python 3.9 or newer from python.org (tick "Add Python to PATH"). Check: `python --version`
2. Unzip. In VS Code: File > Open Folder > the folder that contains `app.py`.
3. Terminal > New Terminal, then:
```
python -m venv venv
venv\Scripts\activate
pip install -r requirements.txt
python tests\run_checks.py
python app.py
```
   * If `activate` is blocked: `Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass`, then activate again.
   * `run_checks.py` must end with `32/32 checks passed` (it uses a temporary database, ~20 s).
   * First `python app.py` trains the ML model (a few seconds). Then open http://127.0.0.1:5000
4. Stop with Ctrl+C. Fresh start: click Reset Data, or delete `soc_system.db`.

No other coding or configuration is needed. Port 5000 busy? Change `port=5000` in the last line of `app.py`.

## What is real and what is simulated

| Real (genuinely implemented) | Simulated / synthetic |
|---|---|
| Flask server, REST API, SQLite database | The traffic: `simulator.py` generates fake firewall and login events with fake IPs |
| Event ingestion (`/api/ingest`), also tested with outside events (`agent/send_event.py`) | The attacks (port scan, brute force...): scripted patterns in `traffic.py` |
| ML model (scikit-learn Isolation Forest): real training and scoring | The ML training data: ~4,000 generated events, not a public dataset |
| Rules: failed logins, silent log source, 3-minute clock (background thread) | The IP block: recorded in the database and audit trail, NOT applied to a real firewall |
| Severity logic, incident grouping and escalation, allowlist | The log sources "firewall-01", "auth-server-01": simulated devices |
| Alerts, acknowledge / false positive, manual block / unblock, audit trail, reports, settings | Test results were measured on synthetic data (not proof of real-world accuracy) |
| Windows failed-logon agent (real data path; parsing tested offline, NOT run on a live PC) | Email / PCAP / Certificate screens: teammate's UI, not connected |

## AI / ML summary

* ONE ML algorithm: **Isolation Forest** (unsupervised anomaly detection), used ONLY for network/firewall events.
* No deep learning, no LLM, no supervised classifier, no public dataset.
* Failed logins and missing logs use plain rules/thresholds (exact conditions; ML would add nothing).
* Details: see `DEMO_AND_VIVA_GUIDE.md`.

## How it works

```
event (simulator / agent / curl) -> POST /api/ingest -> engine.py
   failed login  -> rule: >= threshold failures from one IP inside the window?
   network event -> ML : does the Isolation Forest score it as unusual?
   -> alert (repeat detections fold into ONE incident and can escalate)
   -> severity -> auto-block only if Critical AND high-confidence (allowlist respected)
   -> audit trail -> dashboard (refreshes every 3 s)
background clock (every 5 s): a source silent longer than the limit -> Log Delay alert; logs resume -> alert closes
```

| File | Role |
|---|---|
| `engine.py` | real-time core: ingest, detect, group, escalate, respond, clock |
| `detection/ml_detector.py` | Isolation Forest: train, save, score (6 features) |
| `detection/rules.py` | the two exact rules (failed logins, silent source) |
| `detection/severity.py` | documented severity and high-confidence logic |
| `response/ip_blocker.py` | block / unblock / expiry (simulated firewall) |
| `simulator.py`, `traffic.py` | demo traffic and attack patterns |
| `api.py`, `app.py` | REST API and Flask entry point |
| `config.py` | every threshold (editable ones change live from Configuration) |
| `db/database.py` | SQLite schema |
| `tests/run_checks.py` | 32 automatic checks |
| `agent/` | send real or hand-made events |

## Sending your own events

`POST http://127.0.0.1:5000/api/ingest` with JSON (one event, or `{"events":[...]}`):
```
{"event_type":"login_attempt","source_id":"my-pc","src_ip":"10.0.0.5","login_status":"failed","username":"admin"}
{"event_type":"network_connection","source_id":"fw","src_ip":"1.2.3.4","dst_ip":"192.168.1.9","protocol":"TCP","port":4444,"bytes_transferred":900000}
{"event_type":"heartbeat","source_id":"my-pc"}
```
`python agent\send_event.py failed-login --ip 10.0.0.5 --count 12` does this for you.

## Honest limits

No dashboard login (binds to 127.0.0.1 only); Flask development server; SQLite on one machine; the
"Security Events" screen lists alerts (incidents), while raw events are stored and counted but not browsable.
