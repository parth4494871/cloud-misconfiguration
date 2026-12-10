import sqlite3
import json
from datetime import datetime
from contextlib import closing
from config import DATABASE


def get_db():
    conn = sqlite3.connect(DATABASE)
    conn.row_factory = sqlite3.Row
    return conn


def init_db():
    with closing(get_db()) as conn, conn:
        conn.execute('BEGIN IMMEDIATE')
        conn.execute('''CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT UNIQUE NOT NULL,
            email TEXT UNIQUE NOT NULL,
            password_hash TEXT NOT NULL,
            role TEXT DEFAULT 'user',
            created_at TEXT DEFAULT CURRENT_TIMESTAMP
        )''')
        conn.execute('''CREATE TABLE IF NOT EXISTS scans (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id INTEGER,
            score INTEGER,
            grade TEXT,
            findings TEXT,
            aws_endpoint TEXT,
            timestamp TEXT DEFAULT CURRENT_TIMESTAMP,
            FOREIGN KEY (user_id) REFERENCES users(id)
        )''')
        columns = {r[1] for r in conn.execute('PRAGMA table_info(scans)')}
        additions = {
            'scanner_status': "TEXT DEFAULT '{}'",
            'region': 'TEXT',
            'scan_duration_ms': 'INTEGER',
            'account_id': 'TEXT'
        }
        for name, definition in additions.items():
            if name not in columns:
                conn.execute(f'ALTER TABLE scans ADD COLUMN {name} {definition}')
        _create_lifecycle_tables(conn)


def _create_lifecycle_tables(conn):
    """Persistent findings and their per-scan occurrences (additive migration).

    Existing scans keep their findings JSON untouched; lifecycle tracking
    starts with the first scan after this migration runs.
    """
    conn.execute('''CREATE TABLE IF NOT EXISTS findings (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        fingerprint TEXT NOT NULL UNIQUE,
        finding_uid TEXT NOT NULL UNIQUE,
        rule_id TEXT NOT NULL,
        service TEXT NOT NULL,
        resource_id TEXT NOT NULL,
        resource_name TEXT,
        account_id TEXT NOT NULL,
        region TEXT NOT NULL,
        status TEXT NOT NULL CHECK (status IN ('NEW', 'OPEN', 'RESOLVED', 'REOPENED')),
        first_seen TEXT NOT NULL,
        last_seen TEXT NOT NULL,
        resolved_at TEXT,
        first_scan_id INTEGER,
        last_scan_id INTEGER,
        resolved_scan_id INTEGER
    )''')
    conn.execute('''CREATE INDEX IF NOT EXISTS idx_findings_scope
        ON findings (account_id, service, region, status)''')
    conn.execute('''CREATE TABLE IF NOT EXISTS finding_occurrences (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        finding_id INTEGER NOT NULL REFERENCES findings(id),
        scan_id INTEGER NOT NULL REFERENCES scans(id),
        status_at_detection TEXT NOT NULL,
        severity TEXT NOT NULL,
        issue TEXT,
        impact TEXT,
        evidence TEXT,
        remediation TEXT,
        remediation_detail TEXT,
        detected_at TEXT NOT NULL,
        UNIQUE (finding_id, scan_id)
    )''')
    conn.execute('''CREATE INDEX IF NOT EXISTS idx_occurrences_scan
        ON finding_occurrences (scan_id)''')
    conn.execute('''CREATE TABLE IF NOT EXISTS finding_events (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        finding_id INTEGER NOT NULL REFERENCES findings(id),
        scan_id INTEGER REFERENCES scans(id),
        event TEXT NOT NULL CHECK (event IN ('NEW', 'RESOLVED', 'REOPENED')),
        at TEXT NOT NULL,
        UNIQUE (finding_id, scan_id, event)
    )''')


def create_user(username, email, password_hash, role='user'):
    with closing(get_db()) as conn, conn:
        result = conn.execute('INSERT INTO users (username, email, password_hash, role) VALUES (?, ?, ?, ?)', (username, email, password_hash, role))
        return result.lastrowid


def get_user_by_email(email):
    with closing(get_db()) as conn:
        row = conn.execute('SELECT * FROM users WHERE email = ?', (email,)).fetchone()
        return dict(row) if row else None


def get_user_by_id(user_id):
    with closing(get_db()) as conn:
        row = conn.execute('SELECT * FROM users WHERE id = ?', (user_id,)).fetchone()
        return dict(row) if row else None


def insert_scan(conn, score, grade, findings, user_id=None, aws_endpoint=None,
                scanner_status=None, region=None, scan_duration_ms=None,
                account_id=None):
    """Insert a scan row on an open connection (caller owns the transaction)."""
    result = conn.execute('''INSERT INTO scans
        (user_id, score, grade, findings, aws_endpoint, timestamp,
         scanner_status, region, scan_duration_ms, account_id)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)''',
        (user_id, score, grade, json.dumps(findings), aws_endpoint,
         datetime.now().isoformat(), json.dumps(scanner_status or {}),
         region, scan_duration_ms, account_id))
    return result.lastrowid


def save_scan(score, grade, findings, user_id=None, aws_endpoint=None,
              scanner_status=None, region=None, scan_duration_ms=None,
              account_id=None):
    with closing(get_db()) as conn, conn:
        return insert_scan(conn, score, grade, findings, user_id, aws_endpoint,
                           scanner_status, region, scan_duration_ms, account_id)


def _scan_dict(row):
    item = dict(row)
    item['created_at'] = item.get('timestamp') or item.get('created_at')
    item['findings_json'] = item.get('findings') or '[]'
    return item


def get_scan_history(user_id=None, limit=None):
    query = 'SELECT * FROM scans'
    params = []
    if user_id is not None:
        query += ' WHERE user_id = ?'
        params.append(user_id)
    query += ' ORDER BY id DESC'
    if limit is not None:
        query += ' LIMIT ?'
        params.append(limit)
    with closing(get_db()) as conn:
        return [_scan_dict(r) for r in conn.execute(query, params)]


def get_scan_by_id(scan_id):
    with closing(get_db()) as conn:
        row = conn.execute('SELECT * FROM scans WHERE id = ?', (scan_id,)).fetchone()
        return _scan_dict(row) if row else None
