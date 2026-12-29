import os
import pandas as pd
import psycopg2
from psycopg2.extras import RealDictCursor
from dotenv import load_dotenv

load_dotenv()

DATABASE_URL = os.getenv("DATABASE_URL")


def get_connection():
    if not DATABASE_URL:
        raise ValueError("DATABASE_URL not found. Check your .env file.")
    return psycopg2.connect(DATABASE_URL, cursor_factory=RealDictCursor)


def init_alerts_table():
    conn = get_connection()
    try:
        with conn.cursor() as cursor:
            cursor.execute("""
                CREATE TABLE IF NOT EXISTS anomalies (
                    id SERIAL PRIMARY KEY,
                    anomaly_type TEXT NOT NULL,
                    ip TEXT,
                    metric_value REAL,
                    details TEXT,
                    detected_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
                )
            """)
        conn.commit()
    finally:
        conn.close()


def fetch_logs(limit=1000):
    conn = get_connection()
    try:
        with conn.cursor() as cursor:
            cursor.execute(
                """
                SELECT ip, status, response_time
                FROM logs
                ORDER BY id DESC
                LIMIT %s
                """,
                (limit,),
            )
            rows = cursor.fetchall()
        return pd.DataFrame(rows)
    finally:
        conn.close()


def save_anomalies(anomalies):
    if not anomalies:
        return

    conn = get_connection()
    try:
        with conn.cursor() as cursor:
            for alert in anomalies:
                cursor.execute(
                    """
                    INSERT INTO anomalies (anomaly_type, ip, metric_value, details)
                    VALUES (%s, %s, %s, %s)
                    """,
                    (
                        alert["anomaly_type"],
                        alert["ip"],
                        alert["metric_value"],
                        alert["details"],
                    ),
                )
        conn.commit()
    finally:
        conn.close()


def fetch_anomalies(limit=50):
    conn = get_connection()
    try:
        with conn.cursor() as cursor:
            cursor.execute(
                "SELECT * FROM anomalies ORDER BY id DESC LIMIT %s",
                (limit,),
            )
            rows = cursor.fetchall()
        return [dict(row) for row in rows]
    finally:
        conn.close()