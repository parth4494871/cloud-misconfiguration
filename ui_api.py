"""
ui_api.py — Phase 3 additions, kept in ONE blueprint so it can't collide with Phases 1, 2 and 4.

Adds:
  GET    /api/scans              slim list of scans the user may see (no findings)
  GET    /api/scans/<id>         one scan with findings + scanner status
  DELETE /api/scans/<id>         delete (owner or admin)
  GET    /api/compare?a=&b=      new / fixed / unchanged findings between two scans
  POST   /api/connect/test       try a connection WITHOUT saving it
  GET    /scan/<id>/export.csv   findings as CSV
  GET    /scan/<id>/export.json  findings as JSON
  GET    /compare                compare page
  + friendly 403 / 404 / 500 pages

Register it in app.py with two lines (see FRONTEND_NOTES.md):
    from ui_api import ui_bp
    app.register_blueprint(ui_bp)

Access rule (same as Phase 1): users see their own scans; auditor/admin see all.
It reads the `scans` table directly and does not import from app.py (avoids circular imports).
"""
import csv
import io
import json
import re
from urllib.parse import urlparse

from flask import Blueprint, Response, current_app, g, jsonify, render_template, request, url_for

from auth import login_required
from database import get_db
from findings_api import lifecycle_for_scan

ui_bp = Blueprint('ui', __name__)

PRIVILEGED = ('admin', 'auditor')
SEVERITIES = ('CRITICAL', 'HIGH', 'MEDIUM', 'LOW')

# Extra nav links shown only if the endpoint exists in this app (e.g. Phase 4's admin pages).
# Edit the endpoint names to match Shreyas's routes; unknown ones are skipped silently.
OPTIONAL_NAV = [
    # (endpoint, label, roles allowed to see it)
    ('admin_users', 'Users', ('admin',)),
    ('admin.users', 'Users', ('admin',)),
    ('audit_log', 'Audit log', ('admin', 'auditor')),
    ('admin.audit_log', 'Audit log', ('admin', 'auditor')),
    ('schedules', 'Schedules', ('admin', 'auditor', 'user')),
]


@ui_bp.app_context_processor
def inject_nav():
    user = g.get('user')
    links = []
    if user:
        for endpoint, label, roles in OPTIONAL_NAV:
            if endpoint in current_app.view_functions and user.get('role') in roles:
                links.append({'endpoint': endpoint, 'label': label, 'url': url_for(endpoint)})
    return {'extra_nav': links}


# ---------------------------------------------------------------- helpers
def _json_load(raw, default):
    if raw in (None, ''):
        return default
    try:
        return json.loads(raw) if isinstance(raw, (str, bytes)) else raw
    except (ValueError, TypeError):
        return default


def _row_to_scan(row, with_findings=False):
    """Turn a DB row into a plain dict. Tolerates old rows that lack Phase 1 columns."""
    d = dict(row)
    findings = _json_load(d.get('findings'), [])
    status = _json_load(d.get('scanner_status'), None)
    counts = {s: 0 for s in SEVERITIES}
    for f in findings:
        sev = str(f.get('severity', 'LOW')).upper()
        counts[sev] = counts.get(sev, 0) + 1
    partial = bool(status) and any((v or {}).get('status') != 'ok' for v in status.values())
    out = {
        'id': d['id'],
        'user_id': d.get('user_id'),
        'owner': d.get('owner'),
        'score': d.get('score'),
        'grade': d.get('grade'),
        'created_at': d.get('timestamp') or d.get('created_at'),
        'region': d.get('region'),
        'scan_duration_ms': d.get('scan_duration_ms'),
        'scanner_status': status,
        'scanner_order': list(status) if isinstance(status, dict) else [],
        'partial_scan': partial,
        'findings_count': len(findings),
        'severity_counts': counts,
    }
    if with_findings:
        out['findings'] = findings
    return out


_SELECT = ("SELECT s.*, u.username AS owner FROM scans s "
           "LEFT JOIN users u ON u.id = s.user_id")


def _fetch_scan(scan_id):
    conn = get_db()
    try:
        return conn.execute(_SELECT + " WHERE s.id = ?", (scan_id,)).fetchone()
    finally:
        conn.close()


def _can_view(row):
    user = g.user
    return user['role'] in PRIVILEGED or row['user_id'] == user['id']


def _error(status, message):
    return jsonify({'error': message}), status


def _scan_or_error(scan_id):
    row = _fetch_scan(scan_id)
    if row is None:
        return None, _error(404, 'Scan not found.')
    if not _can_view(row):
        return None, _error(403, 'You do not have access to this scan.')
    return row, None


def _finding_key(f):
    return '|'.join(str(f.get(k, '')) for k in ('id', 'service', 'resource', 'issue'))


# ---------------------------------------------------------------- JSON API
@ui_bp.route('/api/scans')
@login_required
def api_scans():
    limit = max(1, min(request.args.get('limit', 500, type=int), 500))
    sql, params = _SELECT, []
    if g.user['role'] not in PRIVILEGED:
        sql += " WHERE s.user_id = ?"
        params.append(g.user['id'])
    sql += " ORDER BY s.id DESC LIMIT ?"
    params.append(limit)
    conn = get_db()
    try:
        rows = conn.execute(sql, params).fetchall()
    finally:
        conn.close()
    return jsonify({'scans': [_row_to_scan(r) for r in rows]})


@ui_bp.route('/api/scans/<int:scan_id>', methods=['GET'])
@login_required
def api_scan(scan_id):
    row, err = _scan_or_error(scan_id)
    if err:
        return err
    out = _row_to_scan(row, with_findings=True)
    out['account_id'] = row['account_id'] if 'account_id' in row.keys() else None
    out['resolved_findings'] = lifecycle_for_scan(scan_id, out['findings'])
    return jsonify(out)


@ui_bp.route('/api/scans/<int:scan_id>', methods=['DELETE'])
@login_required
def api_delete_scan(scan_id):
    row, err = _scan_or_error(scan_id)
    if err:
        return err
    if g.user['role'] != 'admin' and row['user_id'] != g.user['id']:
        return _error(403, 'Only the owner or an admin can delete a scan.')
    conn = get_db()
    try:
        conn.execute("DELETE FROM scans WHERE id = ?", (scan_id,))
        conn.commit()
    finally:
        conn.close()
    return jsonify({'deleted': scan_id})


@ui_bp.route('/api/compare')
@login_required
def api_compare():
    a_id, b_id = request.args.get('a', type=int), request.args.get('b', type=int)
    if not a_id or not b_id:
        return _error(400, 'Pass two scan ids as ?a=&b=.')
    a_row, err = _scan_or_error(a_id)
    if err:
        return err
    b_row, err = _scan_or_error(b_id)
    if err:
        return err
    a, b = _row_to_scan(a_row, True), _row_to_scan(b_row, True)
    a_keys = {_finding_key(f): f for f in a['findings']}
    b_keys = {_finding_key(f): f for f in b['findings']}
    order = {s: i for i, s in enumerate(SEVERITIES)}
    by_sev = lambda items: sorted(items, key=lambda f: order.get(str(f.get('severity')).upper(), 9))
    slim = lambda s: {k: s[k] for k in ('id', 'score', 'grade', 'created_at')}
    return jsonify({
        'a': slim(a), 'b': slim(b),
        'new': by_sev(f for k, f in b_keys.items() if k not in a_keys),
        'fixed': by_sev(f for k, f in a_keys.items() if k not in b_keys),
        'unchanged': by_sev(f for k, f in b_keys.items() if k in a_keys),
    })


_REGION_RE = re.compile(r'^[a-z]{2}(-[a-z]+)+-\d$')
_LOCAL_HOSTS = {'localhost', '127.0.0.1', '::1', 'localstack', 'host.docker.internal'}


@ui_bp.route('/api/connect/test', methods=['POST'])
@login_required
def api_connect_test():
    """Try the credentials with one read-only call. Nothing is saved or logged."""
    import boto3
    from botocore.config import Config
    from botocore.exceptions import ClientError, EndpointConnectionError, NoCredentialsError

    data = request.get_json(silent=True) or {}
    mode = data.get('mode', 'localstack')
    key, secret = (data.get('aws_access_key') or '').strip(), (data.get('aws_secret_key') or '').strip()
    region = (data.get('region') or '').strip()
    endpoint = None
    if mode not in ('localstack', 'aws'):
        return _error(400, 'Mode must be localstack or aws.')
    if not key or not secret:
        return _error(400, 'Enter both the access key ID and the secret access key.')
    if not _REGION_RE.match(region):
        return _error(400, 'That region does not look right. Try something like us-east-1.')
    if mode == 'localstack':
        endpoint = (data.get('endpoint_url') or 'http://localhost:4566').strip()
        parsed = urlparse(endpoint)
        if parsed.scheme not in ('http', 'https') or (parsed.hostname or '') not in _LOCAL_HOSTS:
            return _error(400, 'LocalStack must be on this machine (localhost or 127.0.0.1).')
    try:
        client = boto3.client('s3', endpoint_url=endpoint, aws_access_key_id=key, aws_secret_access_key=secret,
                              region_name=region, config=Config(connect_timeout=3, read_timeout=5, retries={'max_attempts': 1}))
        n = len(client.list_buckets().get('Buckets', []))
    except EndpointConnectionError:
        return _error(502, 'Cannot reach the endpoint. Is LocalStack running?' if mode == 'localstack' else 'Cannot reach AWS. Check your network and region.')
    except NoCredentialsError:
        return _error(401, 'Those credentials were not accepted.')
    except ClientError as e:
        return _error(401, 'AWS said: ' + e.response.get('Error', {}).get('Message', 'access denied'))
    except Exception as e:  # noqa: BLE001 — never echo secrets, only the exception type
        return _error(502, f'Connection failed ({type(e).__name__}).')
    return jsonify({'ok': True, 'message': f'Connected. S3 is readable and {n} bucket{"" if n == 1 else "s"} found.'})


# ---------------------------------------------------------------- exports
def _safe_cell(v):
    """Stop spreadsheet formula injection: a cell starting with = + - @ gets a leading apostrophe."""
    s = '' if v is None else str(v)
    return "'" + s if s[:1] in ('=', '+', '-', '@') else s


@ui_bp.route('/scan/<int:scan_id>/export.csv')
@login_required
def export_csv(scan_id):
    row = _fetch_scan(scan_id)
    if row is None:
        return render_template('errors/404.html'), 404
    if not _can_view(row):
        return render_template('errors/403.html'), 403
    scan = _row_to_scan(row, True)
    cols = ['id', 'severity', 'service', 'issue', 'resource', 'region', 'impact', 'remediation', 'cis', 'detected_at']
    buf = io.StringIO()
    w = csv.writer(buf)
    w.writerow(cols)
    for f in scan['findings']:
        cis = f.get('cis') or f.get('cis_reference') or f.get('cis_id') or f.get('compliance') or ''
        if isinstance(cis, (list, tuple)):
            cis = ', '.join(map(str, cis))
        elif isinstance(cis, dict):
            cis = ', '.join(map(str, cis.values()))
        w.writerow([_safe_cell(cis if c == 'cis' else f.get(c, '')) for c in cols])
    return Response(buf.getvalue(), mimetype='text/csv',
                    headers={'Content-Disposition': f'attachment; filename=scan_{scan_id}_findings.csv'})


@ui_bp.route('/scan/<int:scan_id>/export.json')
@login_required
def export_json(scan_id):
    row = _fetch_scan(scan_id)
    if row is None:
        return render_template('errors/404.html'), 404
    if not _can_view(row):
        return render_template('errors/403.html'), 403
    scan = _row_to_scan(row, True)
    scan.pop('user_id', None)
    return Response(json.dumps(scan, indent=2), mimetype='application/json',
                    headers={'Content-Disposition': f'attachment; filename=scan_{scan_id}.json'})


# ---------------------------------------------------------------- pages + errors
@ui_bp.route('/compare')
@login_required
def compare_page():
    return render_template('compare.html')


def _wants_json():
    return request.path.startswith('/api/')


@ui_bp.app_errorhandler(403)
def forbidden(_e):
    return (jsonify({'error': 'Forbidden'}), 403) if _wants_json() else (render_template('errors/403.html'), 403)


@ui_bp.app_errorhandler(404)
def not_found(_e):
    return (jsonify({'error': 'Not found'}), 404) if _wants_json() else (render_template('errors/404.html'), 404)


@ui_bp.app_errorhandler(500)
def server_error(_e):
    return (jsonify({'error': 'Server error'}), 500) if _wants_json() else (render_template('errors/500.html'), 500)
