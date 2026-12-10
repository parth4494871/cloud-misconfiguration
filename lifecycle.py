"""
Finding lifecycle: persistent findings, per-scan occurrences, status changes.

    findings              one row per distinct vulnerability (stable fingerprint)
    finding_occurrences   one row per (finding, scan) observation; never rewritten
    finding_events        NEW / RESOLVED / REOPENED transitions

Status rules
    first detection                 -> NEW
    detected again                  -> OPEN
    detected again after RESOLVED   -> REOPENED (resolved_at cleared)
    absent from a complete scan     -> RESOLVED

Resolution safety: a finding is resolved only when the scanner owning its
service finished with status "ok" and no errors, in the same account and
the same scope region. Failed, skipped, crashed or partially failed scanners
resolve nothing. If the account ID is unknown, no lifecycle tracking happens
at all, so findings from different accounts can never be merged or resolved
across each other.

Ordering: every scan carries its start time (scanned_at). A scan that
finishes after a newer scan has been processed cannot move state backwards:
it neither resolves findings seen at or after its start, nor overrides
newer status. All writes for one scan happen in a single BEGIN IMMEDIATE
transaction, which serialises concurrent scans in SQLite.
"""
import json
from contextlib import closing
from datetime import datetime, timezone

from database import get_db, insert_scan
from scanners import identity

NEW, OPEN, RESOLVED, REOPENED = 'NEW', 'OPEN', 'RESOLVED', 'REOPENED'
ACTIVE = (NEW, OPEN, REOPENED)


def utc_now():
    # Fixed precision keeps ISO strings lexicographically comparable.
    return datetime.now(timezone.utc).isoformat(timespec='microseconds')


def complete_services(scanner_status):
    """Services whose scanner completed with no errors (safe to resolve)."""
    done = set()
    for name, info in (scanner_status or {}).items():
        info = info or {}
        if info.get('status') == 'ok' and not info.get('errors'):
            done.add(name)
    return done


def _evidence(f):
    """The full observation as detected, kept verbatim for history.

    `config` holds the AWS configuration values the scanner saw (the
    finding's `evidence` field), so each occurrence shows exactly what was
    misconfigured at that scan, even if it later changes.
    """
    keep = ('id', 'severity', 'service', 'issue', 'resource', 'resource_id',
            'region', 'account_id', 'detected_at', 'cis_control', 'impact')
    snapshot = {k: f.get(k) for k in keep if k in f}
    snapshot['config'] = f.get('evidence') or {}
    return json.dumps(snapshot, sort_keys=True, default=str)


def _event(conn, finding_id, scan_id, event, at):
    conn.execute('INSERT OR IGNORE INTO finding_events (finding_id, scan_id, event, at) '
                 'VALUES (?, ?, ?, ?)', (finding_id, scan_id, event, at))


def _observe(conn, scan_id, account_id, f, scanned_at):
    """Record one detection; return the status recorded for this scan."""
    fp = f['fingerprint']
    row = conn.execute('SELECT * FROM findings WHERE fingerprint = ?', (fp,)).fetchone()
    if row is None:
        service = f['service']
        cur = conn.execute(
            '''INSERT INTO findings (fingerprint, finding_uid, rule_id, service,
                   resource_id, resource_name, account_id, region, status,
                   first_seen, last_seen, first_scan_id, last_scan_id)
               VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
               ON CONFLICT(fingerprint) DO NOTHING''',
            (fp, f['finding_uid'], f['id'], service,
             f.get('resource_id') or identity.resource_id(f.get('resource')),
             f.get('resource'), account_id,
             identity.scope_region(service, f.get('region')), NEW,
             scanned_at, scanned_at, scan_id, scan_id))
        if cur.rowcount:
            finding_id = cur.lastrowid
            _event(conn, finding_id, scan_id, NEW, scanned_at)
            return finding_id, NEW
        row = conn.execute('SELECT * FROM findings WHERE fingerprint = ?', (fp,)).fetchone()

    finding_id = row['id']
    seen = conn.execute('SELECT status_at_detection FROM finding_occurrences '
                        'WHERE finding_id = ? AND scan_id = ?', (finding_id, scan_id)).fetchone()
    if seen:  # this scan was already processed: idempotent
        return finding_id, None

    if scanned_at < row['first_seen']:
        conn.execute('UPDATE findings SET first_seen = ?, first_scan_id = ? WHERE id = ?',
                     (scanned_at, scan_id, finding_id))
    if scanned_at < row['last_seen'] or (
            row['status'] == RESOLVED and scanned_at < (row['resolved_at'] or '')):
        # Older than what is already recorded: keep history, not status.
        return finding_id, OPEN

    if row['status'] == RESOLVED:
        status = REOPENED
        _event(conn, finding_id, scan_id, REOPENED, scanned_at)
    else:
        status = OPEN
    conn.execute('''UPDATE findings SET status = ?, last_seen = ?, last_scan_id = ?,
                        resolved_at = NULL, resolved_scan_id = NULL, resource_name = ?
                    WHERE id = ?''',
                 (status, scanned_at, scan_id, f.get('resource'), finding_id))
    return finding_id, status


def record_scan(conn, scan_id, account_id, region, findings, scanner_status, scanned_at):
    """Apply one scan to the lifecycle tables on an open transaction."""
    summary = {'tracked': False, 'new': 0, 'open': 0, 'reopened': 0, 'resolved': 0,
               'resolution_services': []}
    if not account_id:
        summary['reason'] = 'AWS account ID unavailable; lifecycle not updated.'
        return summary
    summary['tracked'] = True

    seen = set()
    for f in findings:
        fp = f.get('fingerprint')
        if not fp or f.get('account_id') != account_id or fp in seen:
            continue
        seen.add(fp)
        finding_id, status = _observe(conn, scan_id, account_id, f, scanned_at)
        if status is None:
            continue
        conn.execute(
            '''INSERT OR IGNORE INTO finding_occurrences (finding_id, scan_id,
                   status_at_detection, severity, issue, impact, evidence,
                   remediation, remediation_detail, detected_at)
               VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)''',
            (finding_id, scan_id, status, str(f.get('severity', '')).upper(),
             f.get('issue'), f.get('impact'), _evidence(f), f.get('remediation'),
             json.dumps(f.get('remediation_detail')) if f.get('remediation_detail') else None,
             f.get('detected_at') or scanned_at))
        summary[status.lower()] += 1

    for service in sorted(complete_services(scanner_status)):
        scope = identity.scope_region(service, region)
        candidates = conn.execute(
            '''SELECT id, fingerprint FROM findings
               WHERE account_id = ? AND service = ? AND region = ?
                 AND status IN (?, ?, ?) AND last_seen < ?''',
            (account_id, service, scope, *ACTIVE, scanned_at)).fetchall()
        for row in candidates:
            if row['fingerprint'] in seen:
                continue
            conn.execute('''UPDATE findings SET status = ?, resolved_at = ?, resolved_scan_id = ?
                            WHERE id = ?''', (RESOLVED, scanned_at, scan_id, row['id']))
            _event(conn, row['id'], scan_id, RESOLVED, scanned_at)
            summary['resolved'] += 1
        summary['resolution_services'].append(service)
    return summary


def save_scan_with_lifecycle(score, grade, findings, *, user_id=None, aws_endpoint=None,
                             scanner_status=None, region=None, scan_duration_ms=None,
                             account_id=None, scanned_at=None):
    """Save the scan row and update lifecycle state atomically."""
    scanned_at = scanned_at or utc_now()
    with closing(get_db()) as conn:
        conn.isolation_level = None  # explicit transaction control
        conn.execute('BEGIN IMMEDIATE')
        try:
            scan_id = insert_scan(conn, score, grade, findings, user_id, aws_endpoint,
                                  scanner_status, region, scan_duration_ms, account_id)
            summary = record_scan(conn, scan_id, account_id, region, findings,
                                  scanner_status, scanned_at)
            conn.execute('COMMIT')
        except Exception:
            conn.execute('ROLLBACK')
            raise
    return scan_id, summary
