import os
import psycopg2
from psycopg2.extras import RealDictCursor
from dotenv import load_dotenv

load_dotenv()

DATABASE_URL = os.getenv("DATABASE_URL")


def get_connection():
    if not DATABASE_URL:
        raise ValueError("DATABASE_URL is not set in .env")
    return psycopg2.connect(DATABASE_URL, connect_timeout=15)


def init_tables():
    conn = get_connection()
    try:
        with conn.cursor() as cursor:
            cursor.execute("""
                CREATE TABLE IF NOT EXISTS logs (
                    id SERIAL PRIMARY KEY,
                    ip TEXT NOT NULL,
                    status INTEGER NOT NULL,
                    response_time REAL NOT NULL,
                    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                    processed BOOLEAN DEFAULT FALSE
                );
            """)
            # Safely add the processed flag if the logs table already exists
            cursor.execute("""
                ALTER TABLE logs
                ADD COLUMN IF NOT EXISTS processed BOOLEAN DEFAULT FALSE;
            """)
            cursor.execute("""
                CREATE TABLE IF NOT EXISTS anomalies (
                    id SERIAL PRIMARY KEY,
                    anomaly_type TEXT NOT NULL,
                    ip TEXT,
                    metric_value REAL,
                    details TEXT,
                    detected_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
                );
            """)
        conn.commit()
    finally:
        conn.close()


def has_new_logs() -> bool:
    conn = get_connection()
    try:
        with conn.cursor() as cursor:
            cursor.execute(
                "SELECT EXISTS (SELECT 1 FROM logs WHERE processed IS NOT TRUE);"
            )
            return cursor.fetchone()[0]
    finally:
        conn.close()


def fetch_logs(limit: int = 500):
    conn = get_connection()
    try:
        with conn.cursor(cursor_factory=RealDictCursor) as cursor:
            cursor.execute(
                """
                SELECT id, ip, status, response_time, created_at
                FROM logs
                ORDER BY id DESC
                LIMIT %s;
                """,
                (limit,),
            )
            rows = cursor.fetchall()
            return list(reversed(rows))
    finally:
        conn.close()


def mark_logs_processed():
    conn = get_connection()
    try:
        with conn.cursor() as cursor:
            cursor.execute(
                "UPDATE logs SET processed = TRUE WHERE processed IS NOT TRUE;"
            )
        conn.commit()
    finally:
        conn.close()


def save_anomalies(anomalies) -> int:
    if not anomalies:
        return 0

    conn = get_connection()
    inserted_count = 0
    try:
        with conn.cursor() as cursor:
            for alert in anomalies:
                a_type = str(alert["anomaly_type"])
                ip = str(alert["ip"]) if alert.get("ip") is not None else None
                metric_value = (
                    float(alert["metric_value"])
                    if alert.get("metric_value") is not None
                    else None
                )
                details = str(alert["details"])

                cursor.execute(
                    """
                    INSERT INTO anomalies (anomaly_type, ip, metric_value, details)
                    SELECT %s, %s, %s, %s
                    WHERE NOT EXISTS (
                        SELECT 1 FROM anomalies
                        WHERE anomaly_type = %s AND ip = %s AND details = %s
                    );
                    """,
                    (a_type, ip, metric_value, details, a_type, ip, details),
                )
                inserted_count += cursor.rowcount
        conn.commit()
        return inserted_count
    finally:
        conn.close()


def get_alerts(limit: int = 100):
    conn = get_connection()
    try:
        with conn.cursor(cursor_factory=RealDictCursor) as cursor:
            cursor.execute(
                """
                SELECT id, anomaly_type, ip, metric_value, details, detected_at
                FROM anomalies
                ORDER BY id DESC
                LIMIT %s;
                """,
                (limit,),
            )
            return cursor.fetchall()
    finally:
        conn.close()