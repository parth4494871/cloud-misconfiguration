"""
findings_api.py: persistent finding lifecycle views.

  GET /api/findings                 persistent findings (?status=NEW|OPEN|RESOLVED|REOPENED)
  GET /api/findings/summary         counts by current status
  GET /api/findings/<finding_uid>   one finding with its occurrence + event history
  GET /findings                     list page
  GET /findings/<finding_uid>       history page

Access rule (same as scans): auditor/admin see everything; other users see
a persistent finding only if it was observed in one of their own scans, and
only the occurrences from their own scans.
"""
import json

from flask import Blueprint, g, jsonify, render_template, request

from auth import login_required
from database import get_db

findings_bp = Blueprint('findings', __name__)

PRIVILEGED = ('admin', 'auditor')
STATUSES = ('NEW', 'OPEN', 'REOPENED', 'RESOLVED')


def _privileged():
    return g.user['role'] in PRIVILEGED


def _visible_clause(alias='f'):
    """SQL + params restricting persistent findings to what the user may see."""
    if _privileged():
        return '1 = 1', []
    return ('EXISTS (SELECT 1 FROM finding_occurrences vo JOIN scans vs ON vs.id = vo.scan_id '
            f'WHERE vo.finding_id = {alias}.id AND vs.user_id = ?)'), [g.user['id']]


def _occ_scope():
    """Join + where for occurrences the user may see."""
    if _privileged():
        return 'LEFT JOIN scans s ON s.id = o.scan_id', '', []
    return 'JOIN scans s ON s.id = o.scan_id', ' AND s.user_id = ?', [g.user['id']]


_FINDING_COLS = ('finding_uid', 'rule_id', 'service', 'resource_id', 'resource_name',
                 'account_id', 'region', 'status', 'first_seen', 'last_seen', 'resolved_at',
                 'first_scan_id', 'last_scan_id', 'resolved_scan_id')


def _finding_dict(row):
    d = {k: row[k] for k in _FINDING_COLS}
    keys = row.keys()
    for extra in ('occurrences', 'latest_severity', 'latest_issue'):
        if extra in keys:
            d[extra] = row[extra]
    return d


def _list_sql(where_extra=''):
    vis, params = _visible_clause()
    join, occ_where, occ_params = _occ_scope()
    sql = f'''
        SELECT f.*,
          (SELECT COUNT(*) FROM finding_occurrences o {join}
             WHERE o.finding_id = f.id{occ_where}) AS occurrences,
          (SELECT o.severity FROM finding_occurrences o {join}
             WHERE o.finding_id = f.id{occ_where} ORDER BY o.detected_at DESC, o.id DESC LIMIT 1)
             AS latest_severity,
          (SELECT o.issue FROM finding_occurrences o {join}
             WHERE o.finding_id = f.id{occ_where} ORDER BY o.detected_at DESC, o.id DESC LIMIT 1)
             AS latest_issue
        FROM findings f WHERE {vis}{where_extra}'''
    return sql, occ_params + occ_params + occ_params + params


def lifecycle_for_scan(scan_id, findings):
    """Attach current lifecycle state to a scan's findings (in place).

    Returns the findings this scan resolved. Old scans (before lifecycle
    tracking) simply get no `lifecycle` key.
    """
    fps = [f.get('fingerprint') for f in findings if f.get('fingerprint')]
    conn = get_db()
    try:
        by_fp, in_scan = {}, {}
        if fps:
            sql, params = _list_sql(f" AND f.fingerprint IN ({','.join('?' * len(fps))})")
            for row in conn.execute(sql, params + fps):
                by_fp[row['fingerprint']] = row
            in_scan = {r['fingerprint']: r['status_at_detection'] for r in conn.execute(
                '''SELECT f.fingerprint, o.status_at_detection FROM finding_occurrences o
                   JOIN findings f ON f.id = o.finding_id WHERE o.scan_id = ?''', (scan_id,))}
        for f in findings:
            row = by_fp.get(f.get('fingerprint'))
            if row is not None:
                f['lifecycle'] = {**_finding_dict(row),
                                  'status_in_scan': in_scan.get(row['fingerprint'])}
        sql, params = _list_sql(' AND f.resolved_scan_id = ?')
        resolved = [_finding_dict(r) for r in conn.execute(sql, params + [scan_id])]
    finally:
        conn.close()
    return resolved


@findings_bp.route('/api/findings/summary')
@login_required
def api_summary():
    vis, params = _visible_clause()
    conn = get_db()
    try:
        rows = conn.execute(f'SELECT f.status, COUNT(*) AS n FROM findings f WHERE {vis} '
                            'GROUP BY f.status', params).fetchall()
    finally:
        conn.close()
    counts = {s: 0 for s in STATUSES}
    counts.update({r['status']: r['n'] for r in rows})
    return jsonify({'counts': counts, 'total': sum(counts.values())})


@findings_bp.route('/api/findings')
@login_required
def api_findings():
    status = (request.args.get('status') or '').upper()
    if status and status not in STATUSES:
        return jsonify({'error': 'Unknown status.'}), 400
    limit = max(1, min(request.args.get('limit', 500, type=int), 1000))
    extra, extra_params = '', []
    if status:
        extra, extra_params = ' AND f.status = ?', [status]
    sql, params = _list_sql(extra)
    sql += ' ORDER BY f.last_seen DESC, f.id DESC LIMIT ?'
    conn = get_db()
    try:
        rows = conn.execute(sql, params + extra_params + [limit]).fetchall()
    finally:
        conn.close()
    return jsonify({'findings': [_finding_dict(r) for r in rows]})


@findings_bp.route('/api/findings/<finding_uid>')
@login_required
def api_finding(finding_uid):
    sql, params = _list_sql(' AND f.finding_uid = ?')
    join, occ_where, occ_params = _occ_scope()
    conn = get_db()
    try:
        row = conn.execute(sql, params + [finding_uid]).fetchone()
        if row is None:
            return jsonify({'error': 'Finding not found.'}), 404
        occ = conn.execute(
            f'''SELECT o.*, s.id AS scan_exists FROM finding_occurrences o {join}
                WHERE o.finding_id = ?{occ_where} ORDER BY o.detected_at DESC, o.id DESC''',
            [row['id']] + occ_params).fetchall()
        events = [dict(e) for e in conn.execute(
            '''SELECT e.event, e.scan_id, e.at, s.user_id FROM finding_events e
               LEFT JOIN scans s ON s.id = e.scan_id WHERE e.finding_id = ? ORDER BY e.at, e.id''',
            (row['id'],))]
        for e in events:
            # Status changes are shared account state; other users' scan IDs are not.
            if not _privileged() and e['user_id'] != g.user['id']:
                e['scan_id'] = None
            e.pop('user_id')
    finally:
        conn.close()

    def occurrence(o):
        return {'scan_id': o['scan_id'], 'scan_available': o['scan_exists'] is not None,
                'status_at_detection': o['status_at_detection'], 'severity': o['severity'],
                'issue': o['issue'], 'impact': o['impact'],
                'evidence': _loads(o['evidence']), 'remediation': o['remediation'],
                'remediation_detail': _loads(o['remediation_detail']),
                'detected_at': o['detected_at']}

    return jsonify({'finding': _finding_dict(row),
                    'occurrences': [occurrence(o) for o in occ],
                    'events': events})


def _loads(raw):
    if not raw:
        return None
    try:
        return json.loads(raw)
    except (TypeError, ValueError):
        return None


@findings_bp.route('/findings')
@login_required
def findings_page():
    return render_template('findings.html', user=g.user)


@findings_bp.route('/findings/<finding_uid>')
@login_required
def finding_page(finding_uid):
    return render_template('finding_detail.html', finding_uid=finding_uid, user=g.user)
