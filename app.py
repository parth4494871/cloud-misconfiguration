import os
import json
import time
from flask import (Flask, render_template, request, jsonify, redirect,
                   url_for, send_file, g, flash)
from config import SECRET_KEY, DATABASE, UPLOAD_FOLDER
from database import init_db, get_scan_history, get_scan_by_id
from auth import auth_bp, login_required
from aws_connection import (set_aws_config, validate_connection,
                            get_aws_config, build_aws_config, get_account_id)
from scanners.registry import SCANNER_REGISTRY
from risk_engine import calculate_risk, get_service_breakdown, get_top_risks
from report_generator import generate_pdf_report
from ui_api import ui_bp
from findings_api import findings_bp
from lifecycle import save_scan_with_lifecycle, utc_now

app = Flask(__name__)
app.config.update(SECRET_KEY=SECRET_KEY, DATABASE=DATABASE, UPLOAD_FOLDER=UPLOAD_FOLDER)
os.makedirs(UPLOAD_FOLDER, exist_ok=True)
app.register_blueprint(auth_bp, url_prefix='/auth')
app.register_blueprint(ui_bp)
app.register_blueprint(findings_bp)
init_db()


@app.after_request
def add_security_headers(response):
    response.headers['X-Content-Type-Options'] = 'nosniff'
    response.headers['X-Frame-Options'] = 'DENY'
    response.headers['X-XSS-Protection'] = '1; mode=block'
    response.headers['Strict-Transport-Security'] = 'max-age=31536000; includeSubDomains'
    response.headers['Content-Security-Policy'] = "default-src 'self'; script-src 'self' https://cdn.tailwindcss.com; style-src 'self' 'unsafe-inline' https://fonts.googleapis.com; font-src 'self' https://fonts.gstatic.com;"
    return response


def can_access_scan(scan):
    return (g.user['role'] in ('admin', 'auditor') or
            scan['user_id'] == g.user['id'])


def visible_scan_history(limit):
    owner = None if g.user['role'] in ('admin', 'auditor') else g.user['id']
    history = get_scan_history(user_id=owner, limit=limit)
    for scan in history:
        statuses = json.loads(scan.get('scanner_status') or '{}')
        scan['coverage'] = ('Not recorded' if not statuses else
                            'Partial' if any(s['status'] != 'ok' for s in statuses.values()) else 'Complete')
    return history


@app.route('/')
@login_required
def dashboard():
    config = get_aws_config()
    config.pop('aws_access_key', None)
    config.pop('aws_secret_key', None)
    return render_template('index.html', history=visible_scan_history(5),
                           aws_config=config, user=g.user)


@app.route('/connect', methods=['GET', 'POST'])
@login_required
def connect_aws():
    error = None
    if request.method == 'POST':
        try:
            config = build_aws_config(
                mode=request.form.get('mode', ''),
                aws_access_key=request.form.get('aws_access_key', ''),
                aws_secret_key=request.form.get('aws_secret_key', ''),
                region=request.form.get('region', ''),
                endpoint_url=request.form.get('endpoint_url', ''))
            success, message = validate_connection(config)
            if success:
                set_aws_config(mode=config.mode, aws_access_key=config.aws_access_key,
                               aws_secret_key=config.aws_secret_key, region=config.region,
                               endpoint_url=config.endpoint_url)
                flash(message, 'success')
                return redirect(url_for('dashboard'))
            error = message
        except ValueError as exc:
            error = str(exc)
    public_config = get_aws_config()
    placeholder = 'test' if public_config['mode'] == 'localstack' else ''
    public_config['aws_access_key'] = placeholder
    public_config['aws_secret_key'] = placeholder
    return render_template('connect.html', error=error, aws_config=public_config, user=g.user)


@app.route('/api/scan', methods=['POST'])
@login_required
def run_scan():
    started = time.perf_counter()
    scanned_at = utc_now()
    config = get_aws_config()
    # Scopes finding identity; None disables lifecycle updates for this scan.
    account_id = get_account_id()
    findings = []
    scanner_status = {}
    for scanner_class in SCANNER_REGISTRY:
        name = scanner_class.name
        try:
            scanner = scanner_class()
            scanner.account_id = account_id
            result = scanner.run()
            status = result['status']
            if status not in ('ok', 'skipped', 'error'):
                raise ValueError('Unexpected scanner status')
            items = result['findings']
            scanner_status[name] = {
                'status': status, 'message': result['message'],
                'errors': result['errors'], 'findings_count': len(items)
            }
            findings.extend(items)
        except Exception:
            app.logger.warning('Scanner failed: %s', name)
            scanner_status[name] = {
                'status': 'error', 'message': 'Scanner execution failed.',
                'errors': ['ScannerExecutionError'], 'findings_count': 0
            }
    elapsed = int((time.perf_counter() - started) * 1000)
    any_ok = any(s['status'] == 'ok' for s in scanner_status.values())
    partial = not scanner_status or any(s['status'] != 'ok' for s in scanner_status.values())
    data = {'scanner_status': scanner_status, 'partial_scan': partial,
            'region': config['region'], 'scan_duration_ms': elapsed}
    failed = {n: s['errors'] for n, s in scanner_status.items() if s['status'] == 'error'}
    data['failed_scanners'] = failed
    denied = sorted({c for codes in failed.values() for c in codes
                     if 'AccessDenied' in c or 'Unauthorized' in c})
    if denied:
        data['permission_hint'] = (
            'AWS refused some read calls (' + ', '.join(denied) + '). The credentials used '
            'for scanning need read-only access, e.g. the AWS managed policies '
            'SecurityAudit and ViewOnlyAccess.')
    if not any_ok and not findings:
        data['error'] = 'No scanner completed successfully. No score was generated.'
        return jsonify(data), 503
    score, grade = calculate_risk(findings)
    scan_id, lifecycle = save_scan_with_lifecycle(
        score, grade, findings, user_id=g.user['id'],
        aws_endpoint=config['endpoint_url'], scanner_status=scanner_status,
        region=config['region'], scan_duration_ms=elapsed,
        account_id=account_id, scanned_at=scanned_at)
    data.update(scan_id=scan_id, score=score, grade=grade, findings=findings,
                account_id=account_id, lifecycle=lifecycle,
                service_breakdown=get_service_breakdown(findings),
                top_risks=get_top_risks(findings, 5))
    return jsonify(data)


@app.route('/scan/<int:scan_id>')
@login_required
def view_scan(scan_id):
    scan = get_scan_by_id(scan_id)
    if not scan:
        return 'Scan not found', 404
    if not can_access_scan(scan):
        return 'Access denied', 403
    return render_template('scan_detail.html', scan=scan,
                           findings=json.loads(scan['findings_json']),
                           scanner_status=json.loads(scan.get('scanner_status') or '{}'), user=g.user)


@app.route('/history')
@login_required
def scan_history():
    return render_template('history.html', history=visible_scan_history(50), user=g.user)


@app.route('/report/<int:scan_id>')
@login_required
def download_report(scan_id):
    scan = get_scan_by_id(scan_id)
    if not scan:
        return 'Scan not found', 404
    if not can_access_scan(scan):
        return 'Access denied', 403
    data = {'score': scan['score'], 'grade': scan['grade'],
            'findings': json.loads(scan['findings_json']), 'timestamp': scan['created_at'],
            'scanner_status': json.loads(scan.get('scanner_status') or '{}'),
            'region': scan.get('region'), 'scan_duration_ms': scan.get('scan_duration_ms')}
    return send_file(generate_pdf_report(data), mimetype='application/pdf',
                     as_attachment=True, download_name=f'cloud_security_report_scan_{scan_id}.pdf')


if __name__ == '__main__':
    app.run(debug=True, port=5000)
