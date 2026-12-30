import sqlite3
import json
import os
from contextlib import closing
from datetime import datetime

DB_PATH = os.path.join(os.path.dirname(os.path.abspath(__file__)), "webguard.db")

def get_connection():
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON")
    return conn

def init_db():
    """Initializes the database tables if they do not exist."""
    with closing(get_connection()) as conn:
        cursor = conn.cursor()
        cursor.execute("""
            CREATE TABLE IF NOT EXISTS scans (
                id TEXT PRIMARY KEY,
                url TEXT NOT NULL,
                hostname TEXT NOT NULL,
                score INTEGER NOT NULL,
                grade TEXT NOT NULL,
                status_code INTEGER,
                critical_count INTEGER DEFAULT 0,
                high_count INTEGER DEFAULT 0,
                medium_count INTEGER DEFAULT 0,
                low_count INTEGER DEFAULT 0,
                info_count INTEGER DEFAULT 0,
                duration_seconds REAL DEFAULT 0.0,
                scanned_at TEXT NOT NULL,
                full_data_json TEXT NOT NULL
            )
        """)
        cursor.execute("""
            CREATE TABLE IF NOT EXISTS finding_reviews (
                scan_id TEXT NOT NULL REFERENCES scans(id) ON DELETE CASCADE,
                finding_index INTEGER NOT NULL,
                status TEXT NOT NULL,
                owner TEXT NOT NULL,
                notes TEXT NOT NULL,
                PRIMARY KEY (scan_id, finding_index)
            )
        """)
        cursor.execute("""
            CREATE TABLE IF NOT EXISTS recon_runs (
                id TEXT PRIMARY KEY,
                kind TEXT NOT NULL,
                target TEXT NOT NULL,
                created_at TEXT NOT NULL,
                summary_count INTEGER DEFAULT 0,
                data_json TEXT NOT NULL
            )
        """)
        conn.commit()

def save_scan(scan_id, scan_data):
    """Saves a completed scan result to the database."""
    init_db()
    counts = scan_data.get("counts", {})
    with closing(get_connection()) as conn:
        cursor = conn.cursor()
        cursor.execute("""
            INSERT INTO scans (
                id, url, hostname, score, grade, status_code,
                critical_count, high_count, medium_count, low_count, info_count,
                duration_seconds, scanned_at, full_data_json
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """, (
            scan_id,
            scan_data.get("url", ""),
            scan_data.get("hostname", ""),
            scan_data.get("score", 0),
            scan_data.get("grade", "N/A"),
            scan_data.get("status_code", 0),
            counts.get("Critical", 0),
            counts.get("High", 0),
            counts.get("Medium", 0),
            counts.get("Low", 0),
            counts.get("Info", 0),
            scan_data.get("duration_seconds", 0.0),
            scan_data.get("scanned_at", datetime.utcnow().strftime("%Y-%m-%d %H:%M:%S UTC")),
            json.dumps(scan_data)
        ))
        conn.commit()

def get_recent_scans(limit=25):
    """Fetches recent scans for the dashboard history table."""
    init_db()
    with closing(get_connection()) as conn:
        cursor = conn.cursor()
        cursor.execute("""
            SELECT id, url, hostname, score, grade, status_code,
                   critical_count, high_count, medium_count, low_count,
                   duration_seconds, scanned_at
            FROM scans
            ORDER BY scanned_at DESC
            LIMIT ?
        """, (limit,))
        return [dict(row) for row in cursor.fetchall()]

def get_scan_by_id(scan_id):
    """Retrieves full scan data by scan ID."""
    init_db()
    with closing(get_connection()) as conn:
        cursor = conn.cursor()
        cursor.execute("SELECT full_data_json FROM scans WHERE id = ?", (scan_id,))
        row = cursor.fetchone()
        if row:
            return json.loads(row["full_data_json"])
    return None

def get_scans_for_comparison(hostname):
    """Fetches historical scans for the same host to analyze score progression."""
    init_db()
    with closing(get_connection()) as conn:
        cursor = conn.cursor()
        cursor.execute("""
            SELECT id, score, grade, critical_count, high_count, medium_count, scanned_at
            FROM scans
            WHERE hostname = ?
            ORDER BY scanned_at DESC
            LIMIT 5
        """, (hostname,))
        return [dict(row) for row in cursor.fetchall()]

def delete_scan(scan_id):
    """Deletes a scan entry by ID."""
    init_db()
    with closing(get_connection()) as conn:
        cursor = conn.cursor()
        cursor.execute("DELETE FROM scans WHERE id = ?", (scan_id,))
        conn.commit()


def get_finding_reviews(scan_id):
    with closing(get_connection()) as conn:
        rows = conn.execute(
            "SELECT finding_index, status, owner, notes FROM finding_reviews WHERE scan_id = ?",
            (scan_id,),
        )
        return {row["finding_index"]: dict(row) for row in rows}


def save_finding_review(scan_id, finding_index, status, owner, notes):
    with closing(get_connection()) as conn, conn:
        result = conn.execute("""
            INSERT INTO finding_reviews (scan_id, finding_index, status, owner, notes)
            SELECT id, ?, ?, ?, ? FROM scans WHERE id = ?
            ON CONFLICT (scan_id, finding_index) DO UPDATE SET
                status = excluded.status, owner = excluded.owner, notes = excluded.notes
        """, (finding_index, status, owner, notes, scan_id))
        return result.rowcount == 1


def get_asset_inventory():
    """Summarize saved scans by hostname and link to the most recent report."""
    with closing(get_connection()) as conn:
        rows = conn.execute("""
            WITH ranked AS (
                SELECT id, hostname, scanned_at,
                       COUNT(*) OVER (PARTITION BY LOWER(hostname)) AS scan_count,
                       ROW_NUMBER() OVER (
                           PARTITION BY LOWER(hostname) ORDER BY scanned_at DESC, rowid DESC
                       ) AS recency
                FROM scans
                WHERE hostname != ''
            )
            SELECT id, hostname, scanned_at, scan_count
            FROM ranked WHERE recency = 1
            ORDER BY scanned_at DESC, hostname
        """)
        return [dict(row) for row in rows]


def save_recon_run(run_id, kind, target, data, summary_count=0):
    """Persist a subdomain or directory discovery run for history and export."""
    init_db()
    with closing(get_connection()) as conn:
        conn.execute(
            """
            INSERT INTO recon_runs (id, kind, target, created_at, summary_count, data_json)
            VALUES (?, ?, ?, ?, ?, ?)
            """,
            (
                run_id,
                kind,
                target,
                datetime.utcnow().strftime("%Y-%m-%d %H:%M:%S UTC"),
                int(summary_count),
                json.dumps(data),
            ),
        )
        conn.commit()


def get_recon_runs(kind=None, limit=25):
    """List saved subdomain/directory discovery runs."""
    init_db()
    with closing(get_connection()) as conn:
        if kind:
            rows = conn.execute(
                "SELECT id, kind, target, created_at, summary_count FROM recon_runs WHERE kind = ? ORDER BY created_at DESC LIMIT ?",
                (kind, limit),
            )
        else:
            rows = conn.execute(
                "SELECT id, kind, target, created_at, summary_count FROM recon_runs ORDER BY created_at DESC LIMIT ?",
                (limit,),
            )
        return [dict(row) for row in rows]


def get_recon_run_by_id(run_id):
    """Retrieve a full saved recon run dictionary."""
    init_db()
    with closing(get_connection()) as conn:
        row = conn.execute("SELECT id, kind, target, created_at, summary_count, data_json FROM recon_runs WHERE id = ?", (run_id,)).fetchone()
        if row:
            result = dict(row)
            result["data"] = json.loads(result.pop("data_json"))
            return result
    return None

