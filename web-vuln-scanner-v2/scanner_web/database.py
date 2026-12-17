import json
import os
import sqlite3

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
HISTORY_DB_PATH = os.path.join(BASE_DIR, "scan_history.db")


def init_db():
    conn = sqlite3.connect(HISTORY_DB_PATH)
    cursor = conn.cursor()
    cursor.execute("""
        CREATE TABLE IF NOT EXISTS scan_history (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            target_url TEXT NOT NULL,
            scan_time TEXT NOT NULL,
            urls_analyzed INTEGER NOT NULL,
            forms_analyzed INTEGER NOT NULL,
            total_vulns INTEGER NOT NULL,
            details_json TEXT NOT NULL
        )
    """)
    conn.commit()
    conn.close()


def get_previous_score(target_url):
    """Fetch the security score of the most recent prior scan for the same target URL."""
    conn = sqlite3.connect(HISTORY_DB_PATH)
    cursor = conn.cursor()
    cursor.execute(
        "SELECT details_json FROM scan_history WHERE target_url = ? ORDER BY id DESC LIMIT 1",
        (target_url,)
    )
    row = cursor.fetchone()
    conn.close()
    if not row:
        return None
    try:
        data = json.loads(row[0])
        return data.get("security_score")
    except Exception:
        return None


def save_scan_result(result):
    conn = sqlite3.connect(HISTORY_DB_PATH)
    cursor = conn.cursor()
    cursor.execute(
        """INSERT INTO scan_history
           (target_url, scan_time, urls_analyzed, forms_analyzed, total_vulns, details_json)
           VALUES (?, ?, ?, ?, ?, ?)""",
        (
            result["target_url"],
            result["scan_time"],
            result["urls_count"],
            result["forms_count"],
            result["total_vulns"],
            json.dumps(result, ensure_ascii=False),
        ),
    )
    new_id = cursor.lastrowid
    conn.commit()
    conn.close()
    return new_id


def get_scan_history(limit=10):
    conn = sqlite3.connect(HISTORY_DB_PATH)
    cursor = conn.cursor()
    cursor.execute("SELECT * FROM scan_history ORDER BY id DESC LIMIT ?", (limit,))
    rows = cursor.fetchall()
    conn.close()
    return rows


def get_scan_by_id(record_id):
    conn = sqlite3.connect(HISTORY_DB_PATH)
    cursor = conn.cursor()
    cursor.execute("SELECT details_json FROM scan_history WHERE id = ?", (record_id,))
    row = cursor.fetchone()
    conn.close()
    return json.loads(row[0]) if row else None


def clear_all_history():
    conn = sqlite3.connect(HISTORY_DB_PATH)
    cursor = conn.cursor()
    cursor.execute("DELETE FROM scan_history")
    conn.commit()
    conn.close()