from collections import Counter
from datetime import datetime
import psutil
from sklearn.ensemble import IsolationForest

from database import insert_alert, insert_event

COMMON_PORTS = {80, 443, 53, 123, 22, 25, 587, 993, 995, 3389, 8080, 8443}


def _safe_process_name(pid):
    if not pid:
        return "System/Unknown"
    try:
        return psutil.Process(pid).name()
    except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess):
        return f"PID-{pid}"


def collect_connections():
    now = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    records = []

    try:
        conns = psutil.net_connections(kind="inet")
    except (psutil.AccessDenied, psutil.Error):
        return records

    for c in conns:
        laddr = c.laddr
        raddr = c.raddr
        local_ip = laddr.ip if laddr else ""
        local_port = laddr.port if laddr else 0
        remote_ip = raddr.ip if raddr else ""
        remote_port = raddr.port if raddr else 0

        # Skip purely local listeners with no remote endpoint
        if not remote_ip:
            continue

        records.append(
            {
                "timestamp": now,
                "local_ip": local_ip,
                "local_port": local_port,
                "remote_ip": remote_ip,
                "remote_port": remote_port,
                "status": str(c.status),
                "pid": c.pid or 0,
                "process_name": _safe_process_name(c.pid),
            }
        )

    return records


def run_detection_cycle(simulated_records=None):
    records = simulated_records if simulated_records is not None else collect_connections()
    if not records:
        return {"scanned": 0, "suspicious": 0, "alerts_created": 0}

    ip_counts = Counter(r["remote_ip"] for r in records)
    proc_counts = Counter(r["process_name"] for r in records)
    total_conns = len(records)

    # Scikit-learn IsolationForest over [remote_port, ip_frequency, proc_frequency]
    features = [
        [
            float(r["remote_port"] or 0),
            float(ip_counts[r["remote_ip"]]),
            float(proc_counts[r["process_name"]]),
        ]
        for r in records
    ]

    ml_flags = [1] * len(features)
    if len(features) >= 6:
        model = IsolationForest(contamination=0.15, random_state=42)
        ml_flags = model.fit_predict(features)

    suspicious_count = 0
    alerts_created = 0

    for idx, rec in enumerate(records):
        reasons = []
        severity = "LOW"
        alert_type = ""

        rport = rec["remote_port"] or 0
        rip = rec["remote_ip"]
        pname = rec["process_name"]
        rep_count = ip_counts[rip]

        # Rule 1: Unusual / non-standard remote port
        if rport > 0 and rport not in COMMON_PORTS and (rport < 49152):
            reasons.append(f"Unusual remote port {rport}")
            severity = "MEDIUM"
            alert_type = "UNUSUAL_PORT"

        # Rule 2: Repeated connections to the same remote IP
        if rep_count >= 5:
            reasons.append(f"Repeated connections ({rep_count}) to {rip}")
            severity = "HIGH"
            alert_type = "REPEATED_CONNECTION"

        # Rule 3: Abnormal overall connection frequency burst
        if total_conns >= 40 and rep_count >= 3:
            reasons.append(f"High connection frequency burst ({total_conns} active)")
            severity = "HIGH"
            alert_type = "ABNORMAL_FREQUENCY"

        # Scikit-learn anomaly detection flag (-1 = outlier/anomaly)
        if ml_flags[idx] == -1:
            reasons.append("ML anomaly detected (IsolationForest)")
            if severity == "LOW":
                severity = "MEDIUM"
            if not alert_type:
                alert_type = "ML_ANOMALY"

        is_suspicious = 1 if reasons else 0
        rec["is_suspicious"] = is_suspicious
        rec["reason"] = "; ".join(reasons) if reasons else "Normal"

        insert_event(rec)

        if is_suspicious:
            suspicious_count += 1
            insert_alert(
                {
                    "timestamp": rec["timestamp"],
                    "severity": severity,
                    "alert_type": alert_type,
                    "remote_ip": rip,
                    "remote_port": rport,
                    "process_name": pname,
                    "message": f"{pname} -> {rip}:{rport} | {rec['reason']}",
                }
            )
            alerts_created += 1

    return {
        "scanned": len(records),
        "suspicious": suspicious_count,
        "alerts_created": alerts_created,
    }


if __name__ == "__main__":
    summary = run_detection_cycle()
    print("Scan complete:", summary)