import os
import sqlite3
import pandas as pd

# SQLite uses a local file path on your PC (not a localhost URL).
# This points to <project-root>/logs.db
DB_PATH = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "logs.db"))


def get_connection():
    conn = sqlite3.connect(DB_PATH, timeout=10)
    conn.row_factory = sqlite3.Row
    return conn


def init_alerts_table():
    conn = get_connection()
    cursor = conn.cursor()

    cursor.execute("""
        CREATE TABLE IF NOT EXISTS anomalies (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            anomaly_type TEXT NOT NULL,
            ip TEXT,
            metric_value REAL,
            details TEXT,
            detected_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
        )
    """)

    conn.commit()
    conn.close()


def fetch_logs(limit=1000):
    conn = get_connection()
    query = """
        SELECT ip, status, response_time
        FROM logs
        ORDER BY rowid DESC
        LIMIT ?
    """
    df = pd.read_sql_query(query, conn, params=(limit,))
    conn.close()
    return df


def save_anomalies(anomalies):
    if not anomalies:
        return

    conn = get_connection()
    cursor = conn.cursor()

    for alert in anomalies:
        cursor.execute(
            """
            INSERT INTO anomalies (anomaly_type, ip, metric_value, details)
            VALUES (?, ?, ?, ?)
            """,
            (
                alert["anomaly_type"],
                alert["ip"],
                alert["metric_value"],
                alert["details"],
            ),
        )

    conn.commit()
    conn.close()


def fetch_anomalies(limit=50):
    conn = get_connection()
    cursor = conn.cursor()

    cursor.execute(
        "SELECT * FROM anomalies ORDER BY id DESC LIMIT ?",
        (limit,),
    )
    rows = cursor.fetchall()
    conn.close()

    return [dict(row) for row in rows]