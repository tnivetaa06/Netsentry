import sqlite3
from pathlib import Path

DB_PATH = Path(__file__).resolve().parent / "netsentry.db"


def get_connection():
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn


def init_db():
    with get_connection() as conn:
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS network_events (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp TEXT NOT NULL,
                local_ip TEXT,
                local_port INTEGER,
                remote_ip TEXT,
                remote_port INTEGER,
                status TEXT,
                pid INTEGER,
                process_name TEXT,
                is_suspicious INTEGER DEFAULT 0,
                reason TEXT
            )
            """
        )
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS alerts (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp TEXT NOT NULL,
                severity TEXT NOT NULL,
                alert_type TEXT NOT NULL,
                remote_ip TEXT,
                remote_port INTEGER,
                process_name TEXT,
                message TEXT NOT NULL
            )
            """
        )
        conn.commit()


def insert_event(event):
    with get_connection() as conn:
        conn.execute(
            """
            INSERT INTO network_events (
                timestamp, local_ip, local_port, remote_ip, remote_port,
                status, pid, process_name, is_suspicious, reason
            )
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                event["timestamp"],
                event["local_ip"],
                event["local_port"],
                event["remote_ip"],
                event["remote_port"],
                event["status"],
                event["pid"],
                event["process_name"],
                int(event["is_suspicious"]),
                event["reason"],
            ),
        )
        conn.commit()


def insert_alert(alert):
    with get_connection() as conn:
        conn.execute(
            """
            INSERT INTO alerts (
                timestamp, severity, alert_type, remote_ip,
                remote_port, process_name, message
            )
            VALUES (?, ?, ?, ?, ?, ?, ?)
            """,
            (
                alert["timestamp"],
                alert["severity"],
                alert["alert_type"],
                alert["remote_ip"],
                alert["remote_port"],
                alert["process_name"],
                alert["message"],
            ),
        )
        conn.commit()


def fetch_recent_events(limit=60):
    with get_connection() as conn:
        rows = conn.execute(
            "SELECT * FROM network_events ORDER BY id DESC LIMIT ?",
            (limit,),
        ).fetchall()
        return [dict(r) for r in rows]


def fetch_recent_alerts(limit=60):
    with get_connection() as conn:
        rows = conn.execute(
            "SELECT * FROM alerts ORDER BY id DESC LIMIT ?",
            (limit,),
        ).fetchall()
        return [dict(r) for r in rows]


def get_stats():
    with get_connection() as conn:
        total_events = conn.execute(
            "SELECT COUNT(*) AS cnt FROM network_events"
        ).fetchone()["cnt"]
        suspicious_events = conn.execute(
            "SELECT COUNT(*) AS cnt FROM network_events WHERE is_suspicious = 1"
        ).fetchone()["cnt"]
        total_alerts = conn.execute(
            "SELECT COUNT(*) AS cnt FROM alerts"
        ).fetchone()["cnt"]
        high_alerts = conn.execute(
            "SELECT COUNT(*) AS cnt FROM alerts WHERE severity = 'HIGH'"
        ).fetchone()["cnt"]

        top_processes = [
            dict(r)
            for r in conn.execute(
                """
                SELECT process_name, COUNT(*) AS count
                FROM network_events
                GROUP BY process_name
                ORDER BY count DESC
                LIMIT 5
                """
            ).fetchall()
        ]

        alert_breakdown = [
            dict(r)
            for r in conn.execute(
                """
                SELECT alert_type, COUNT(*) AS count
                FROM alerts
                GROUP BY alert_type
                ORDER BY count DESC
                """
            ).fetchall()
        ]

        return {
            "total_events": total_events,
            "suspicious_events": suspicious_events,
            "total_alerts": total_alerts,
            "high_alerts": high_alerts,
            "top_processes": top_processes,
            "alert_breakdown": alert_breakdown,
        }


def clear_logs():
    with get_connection() as conn:
        conn.execute("DELETE FROM network_events")
        conn.execute("DELETE FROM alerts")
        conn.commit()


if __name__ == "__main__":
    init_db()
    print("Database ready at:", DB_PATH)