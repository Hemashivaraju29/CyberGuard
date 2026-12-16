
import sqlite3
from pathlib import Path

DB_PATH = Path(__file__).resolve().parent.parent / "scan_history.db"


def get_connection():
    return sqlite3.connect(DB_PATH)


def initialize_database():
    with get_connection() as connection:
        connection.execute("""
            CREATE TABLE IF NOT EXISTS scan_history (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                scan_time TEXT NOT NULL,
                website TEXT NOT NULL,
                http_status INTEGER,
                missing_headers INTEGER
            )
        """)


def save_scan(results):
    missing_headers = sum(
        1 for item in results.get("security_headers", [])
        if item.get("status") == "Missing"
    )

    with get_connection() as connection:
        connection.execute("""
            INSERT INTO scan_history
            (scan_time, website, http_status, missing_headers)
            VALUES (?, ?, ?, ?)
        """, (
            results.get("scan_time", ""),
            results.get("final_url", results.get("url", "Unknown")),
            results.get("status_code"),
            missing_headers
        ))


def get_scan_history():
    with get_connection() as connection:
        rows = connection.execute("""
            SELECT id, scan_time, website, http_status, missing_headers
            FROM scan_history
            ORDER BY id DESC
        """).fetchall()

    return rows


def get_scan_by_id(scan_id):
    with get_connection() as connection:
        row = connection.execute("""
            SELECT id, scan_time, website, http_status, missing_headers
            FROM scan_history
            WHERE id = ?
        """, (scan_id,)).fetchone()

    return row
