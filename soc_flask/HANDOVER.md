# SOC project: hand-over note for merging

Branch: `feature/live-lan-demo`. The Unified build retains its original styling and local email module. Python 3.14 on Windows 11. Flask + SQLite + scikit-learn.

## What the SOC does

| Feature | How it is detected |
|---|---|
| Network threats | Isolation Forest (ML) on network events. Live source: Windows Firewall log of blocked inbound connections (not packet capture) |
| Delayed / missing logs | Rule: a source silent longer than `LOG_DELAY_THRESHOLD_SECONDS` raises a Log Delay alert; it resolves when the source reports again |
| Repeated failed logins | Rule: N failed logins from one IP in a window. Live source: Windows Security log, event 4625 |
| Alert triage (extra) | Gradient-boosting classifier trained on the Microsoft GUIDE dataset (87% accuracy on 100k unseen alerts). Works on GUIDE-format `security_alert` events only; optional |

Auto-response (blocking) is a database record only. It never touches a real firewall. In `--lan` mode it is forced OFF.

## Run it

```
python -m venv venv
.\venv\Scripts\Activate.ps1
pip install -r requirements.txt
python app.py                        # this computer only (127.0.0.1)
python app.py --lan --key YOURKEY    # LAN demo: other computers may view (read-only) and send events (key needed)
```

- The Isolation Forest trains itself on first run.
- The triage model needs `data/guide_train_large.csv` and `data/guide_test_large.csv` (not in Git, about 90 MB; ask Riswa), then `python train_triage.py`. Without them triage is simply off.

## What was added to the original project

| File | Change |
|---|---|
| `app.py` | `--lan`, `--key`, `--port` options; LAN mode forces auto-response OFF |
| `api.py` | ingest key check; LAN read-only guard; `/api/triage/info`, `/api/triage/predict`; summary adds `response_by_severity` and `policy` |
| `engine.py` | `security_alert` event type + triage check; device name in two alert texts |
| `config.py`, `detection/severity.py`, `response/ip_blocker.py` | triage settings, severity rules, "no source IP" wording |
| `detection/ml_detector.py` | `_is_private` now covers 172.16.0.0/12 |
| `detection/triage_model.py`, `train_triage.py` | new: GUIDE triage model and its trainer |
| `templates/index.html`, `static/js/app.js` | severity chips on the Automated Responses card; new "How it works" page |
| `agent/soc_agent.py` | new monitoring agent (heartbeat, failed-logon and firewall-log collectors), standard library only |
| `agent/install_agent.ps1`, `uninstall_agent.ps1` | install/remove as a scheduled task; every Windows setting changed is saved first and restored on uninstall |
| `agent/audit_logon.ps1`, `firewall_logging.ps1` | read / enable / restore the two Windows logging settings |
| `agent/demo_fail_logins.py`, `demo_scan.py`, `demo_fake_firewall_log.py` | demo tools with built-in safety limits |
| `tests/check_lan.py`, `check_agent.py`, `check_collector.py` | new offline checks |

`agent/send_event.py` and `agent/windows_failed_logins.py` are the original tools and are unchanged (the old failed-logon agent does not send the API key; `soc_agent.py` replaces it).

## API notes

- Event types for `POST /api/ingest`: `network_connection`, `login_attempt`, `heartbeat`, `security_alert`. Batches are accepted as `{"events": [...]}`.
- When `SOC_API_KEY` is set (`--key`), `/api/ingest` from any computer other than the SOC itself needs the header `X-API-Key`.
- In `--lan` mode, requests from other computers must be GET, except keyed `/api/ingest`. Other remote writes and all remote email API requests return 403. Requests from the SOC computer itself are always allowed.
- There is no login on the dashboard and no CORS configuration.

## Tests (all offline, use temporary databases)

```
python tests\check_lan.py         # LAN key and read-only guard (11)
python tests\check_agent.py       # agent safety, retry, privacy (25)
python tests\check_collector.py   # failed-logon and firewall collectors, demo-tool limits (42)
```

## Status (be honest in the evaluation)

| Verified | Pending |
|---|---|
| Failed-login chain with real Windows event 4625 on Laptop 1; agent heartbeat to the SOC; install/uninstall dry runs; restore scripts | Two-laptop heartbeat over Wi-Fi; installed scheduled task at boot; a real port scan against the second laptop; the real `pfirewall.log` line format |

## Unified integration notes

- Likely conflicts: `templates/index.html`, `static/js/app.js`, `api.py`, `app.py`, `requirements.txt` (pandas was added).
- Plain `python app.py` behaves as before; new protections only activate with `--lan` / `--key`.
- Not in Git: `soc_system.db`, `model/*.joblib`, `data/*.csv`, `venv/`.

## Limits

- Network monitoring covers only inbound connection attempts blocked and logged by the monitored laptop's Windows Firewall. No payloads, no allowed traffic, no other devices.
- Failed logons made on the laptop itself are labelled with that laptop's own LAN IP.
- The Isolation Forest was trained on generated traffic, so real networks may need tuning.
- The shared key travels over plain HTTP: use only on a private network you trust.
