"""Offline integration smoke test. Uses a temporary database and mock scanners."""
import json
import tempfile
from pathlib import Path
from unittest.mock import patch


def main():
    import config
    with tempfile.TemporaryDirectory() as tmp:
        config.DATABASE = str(Path(tmp) / 'test.db')
        config.UPLOAD_FOLDER = str(Path(tmp) / 'uploads')
        import database
        # Create an old-style scans table before running the migration.
        with database.get_db() as conn:
            conn.execute('''CREATE TABLE scans (
                id INTEGER PRIMARY KEY AUTOINCREMENT, user_id INTEGER,
                score INTEGER, grade TEXT, findings TEXT, aws_endpoint TEXT,
                timestamp TEXT DEFAULT CURRENT_TIMESTAMP)''')
            conn.execute("INSERT INTO scans(score,grade,findings) VALUES(75,'C','[]')")
        conn.close()
        database.init_db()
        database.init_db()
        assert database.get_scan_by_id(1)['score'] == 75
        assert database.get_scan_by_id(1)['scanner_status'] == '{}'
        print('PASS: Existing records preserved; repeated migration works.')

        from app import app
        from auth import create_token
        owner = database.create_user('owner', 'owner@example.test', 'unused', 'user')
        other = database.create_user('other', 'other@example.test', 'unused', 'user')
        admin = database.create_user('auditor', 'audit@example.test', 'unused', 'auditor')
        app.config['TESTING'] = True

        class BrokenScanner:
            name = 'Broken'
            def run(self):
                raise RuntimeError('Simulated scanner failure')

        class GoodScanner:
            name = 'S3'
            def run(self):
                return {'status':'ok','message':'Scan completed.','errors':[],
                    'findings':[{'id':'TEST-001','severity':'HIGH','service':'S3',
                    'issue':'Example finding','resource':'demo','impact':'Example impact',
                    'remediation':'Example remediation','region':'us-east-1',
                    'detected_at':'2026-12-07T00:00:00Z'}]}

        class SkippedScanner:
            name = 'RDS'
            def run(self):
                return {'status':'skipped','message':'Unavailable','errors':[],'findings':[]}

        client = app.test_client()
        def login(user_id, role='user'):
            client.set_cookie('token', create_token(user_id, role))
        login(owner)
        with patch('app.SCANNER_REGISTRY', [BrokenScanner, GoodScanner, SkippedScanner]):
            response = client.post('/api/scan')
        assert response.status_code == 200, response.get_data(as_text=True)
        result = response.get_json()
        assert result['partial_scan'] is True
        assert result['scanner_status']['Broken']['status'] == 'error'
        assert result['scanner_status']['S3']['status'] == 'ok'
        assert result['scanner_status']['RDS']['status'] == 'skipped'
        assert len(result['findings']) == 1
        scan_id = result['scan_id']
        saved = database.get_scan_by_id(scan_id)
        assert json.loads(saved['scanner_status']) == result['scanner_status']
        assert saved['region'] == result['region']
        assert saved['scan_duration_ms'] == result['scan_duration_ms']
        print('PASS: One failing scanner does not stop the others; status saved.')
        assert client.get('/').status_code == 200
        assert client.get('/history').status_code == 200
        assert client.get(f'/scan/{scan_id}').status_code == 200
        pdf = client.get(f'/report/{scan_id}')
        assert pdf.status_code == 200 and pdf.data.startswith(b'%PDF')
        assert client.get('/scan/999999').status_code == 404
        print('PASS: Dashboard, history, detail, PDF and 404.')
        login(other)
        assert client.get(f'/scan/{scan_id}').status_code == 403
        assert client.get(f'/report/{scan_id}').status_code == 403
        assert not database.get_scan_history(user_id=other)
        login(admin, 'auditor')
        assert client.get(f'/scan/{scan_id}').status_code == 200
        print('PASS: Scan and PDF ownership; auditor access.')
        login(owner)
        count = len(database.get_scan_history(user_id=owner))
        with patch('app.SCANNER_REGISTRY', [BrokenScanner]):
            response = client.post('/api/scan')
        assert response.status_code == 503
        assert 'score' not in response.get_json()
        assert len(database.get_scan_history(user_id=owner)) == count
        print('PASS: Entirely failed scan does not create a misleading score.')
        print('ALL INTEGRATION CHECKS PASSED (mock scanners).')

if __name__ == '__main__':
    main()
