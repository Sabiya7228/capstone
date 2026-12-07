"""
app.py - Flask entry point.

    python app.py      then open http://127.0.0.1:5000

On start-up the detection engine begins running in the background (it loads the
saved ML model, or trains one the first time - takes a few seconds). From then
on, every event sent to /api/ingest (by the simulator or a real agent) is
analysed the moment it arrives; nothing needs to be "run".
"""

import argparse
import os
import socket

from flask import Flask, jsonify, render_template

from api import _is_local_client, api
from email_security.routes import app as email_api
from db.database import init_db
from engine import engine


def create_app(start_engine=True):
    init_db()
    app = Flask(__name__)
    app.register_blueprint(api)
    app.register_blueprint(email_api)
    app.config["MAX_CONTENT_LENGTH"] = 200 * 1024 * 1024

    @app.before_request
    def keep_email_evidence_local():
        from flask import request

        if (os.environ.get("SOC_LAN_MODE") == "1" and request.blueprint == "email"
                and not _is_local_client()):
            return jsonify(error="Email analysis is available on the SOC computer only."), 403

    @app.route("/")
    def index():
        return render_template("index.html")

    if start_engine:
        engine.start()
    return app


if __name__ != "__main__":
    app = create_app()


def lan_addresses():
    """This computer's address(es) on the local network, e.g. 192.168.1.20."""
    found = set()
    try:                                    # the address used to reach "the internet" (no data is sent)
        probe = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        probe.connect(("8.8.8.8", 80))
        found.add(probe.getsockname()[0])
        probe.close()
    except OSError:
        pass
    try:                                    # fallback when there is no internet route (e.g. phone hotspot)
        found.update(socket.gethostbyname_ex(socket.gethostname())[2])
    except OSError:
        pass
    return sorted(ip for ip in found if not ip.startswith("127."))


if __name__ == "__main__":
    ap = argparse.ArgumentParser(description="SentinelSOC. Default: this computer only (127.0.0.1).")
    ap.add_argument("--lan", action="store_true",
                    help="listen on the local network so other computers can open the dashboard and send events")
    ap.add_argument("--key", default=os.environ.get("SOC_API_KEY", ""),
                    help="shared secret other computers must send in the X-API-Key header when posting events")
    ap.add_argument("--port", type=int, default=5000)
    a = ap.parse_args()
    if a.key:
        os.environ["SOC_API_KEY"] = a.key
    if a.lan:
        os.environ["SOC_LAN_MODE"] = "1"
        if not a.key:
            ap.error("--lan requires an event key via --key or SOC_API_KEY")
    app = create_app()
    print("SOC engine running.")
    print(f"  This computer:  http://127.0.0.1:{a.port}")
    if a.lan:
        for ip in lan_addresses():
            print(f"  Other computers: http://{ip}:{a.port}   (read-only dashboard)")
        print("  Event ingestion requires the configured API key.")
        print("  If Windows asks about the firewall, allow PRIVATE networks.")
        print("  Auto-response:  OFF (no automatic blocking in LAN mode)")
    app.run(host="0.0.0.0" if a.lan else "127.0.0.1", port=a.port, debug=False, threaded=True)
