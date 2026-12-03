from datetime import datetime
from flask import Flask, jsonify, render_template, request

from database import (
    clear_logs,
    fetch_recent_alerts,
    fetch_recent_events,
    get_stats,
    init_db,
)
from detector import run_detection_cycle

app = Flask(__name__)
init_db()


@app.route("/")
def index():
    return render_template("index.html")


@app.route("/api/status")
def api_status():
    limit = max(1, min(request.args.get("limit", default=60, type=int), 200))
    return jsonify(
        {
            "stats": get_stats(),
            "events": fetch_recent_events(limit=limit),
            "alerts": fetch_recent_alerts(limit=limit),
        }
    )


@app.route("/api/scan", methods=["POST"])
def api_scan():
    summary = run_detection_cycle()
    return jsonify(
        {
            "summary": summary,
            "stats": get_stats(),
            "events": fetch_recent_events(limit=60),
            "alerts": fetch_recent_alerts(limit=60),
        }
    )


@app.route("/api/simulate", methods=["POST"])
def api_simulate():
    now = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    mock_traffic = [
        {
            "timestamp": now,
            "local_ip": "192.168.1.15",
            "local_port": 54110,
            "remote_ip": "185.220.101.45",
            "remote_port": 4444,
            "status": "ESTABLISHED",
            "pid": 9912,
            "process_name": "powershell.exe",
        },
        {
            "timestamp": now,
            "local_ip": "192.168.1.15",
            "local_port": 54111,
            "remote_ip": "185.220.101.45",
            "remote_port": 4444,
            "status": "ESTABLISHED",
            "pid": 9912,
            "process_name": "powershell.exe",
        },
        {
            "timestamp": now,
            "local_ip": "192.168.1.15",
            "local_port": 54112,
            "remote_ip": "185.220.101.45",
            "remote_port": 4444,
            "status": "ESTABLISHED",
            "pid": 9912,
            "process_name": "powershell.exe",
        },
        {
            "timestamp": now,
            "local_ip": "192.168.1.15",
            "local_port": 54113,
            "remote_ip": "185.220.101.45",
            "remote_port": 4444,
            "status": "ESTABLISHED",
            "pid": 9912,
            "process_name": "powershell.exe",
        },
        {
            "timestamp": now,
            "local_ip": "192.168.1.15",
            "local_port": 54114,
            "remote_ip": "185.220.101.45",
            "remote_port": 4444,
            "status": "ESTABLISHED",
            "pid": 9912,
            "process_name": "powershell.exe",
        },
        {
            "timestamp": now,
            "local_ip": "192.168.1.15",
            "local_port": 54120,
            "remote_ip": "142.250.190.78",
            "remote_port": 443,
            "status": "ESTABLISHED",
            "pid": 4120,
            "process_name": "chrome.exe",
        },
    ]
    summary = run_detection_cycle(simulated_records=mock_traffic)
    return jsonify(
        {
            "summary": summary,
            "stats": get_stats(),
            "events": fetch_recent_events(limit=60),
            "alerts": fetch_recent_alerts(limit=60),
        }
    )


@app.route("/api/clear", methods=["POST"])
def api_clear():
    clear_logs()
    return jsonify(
        {
            "stats": get_stats(),
            "events": [],
            "alerts": [],
        }
    )


if __name__ == "__main__":
    app.run(host="127.0.0.1", port=5000, debug=True)