"""Shared helpers for remediation / identity / lifecycle tests (offline, temp SQLite)."""
import importlib
import sys

import pytest

import database
from scanners import identity
from scanners.remediation import remediation_for
from scanners.rules import get_rule

ACCOUNT = "111111111111"
OTHER_ACCOUNT = "222222222222"
REGION = "us-east-1"


@pytest.fixture
def db(tmp_path, monkeypatch):
    """Point the app at a fresh temporary database and migrate it."""
    monkeypatch.setattr(database, "DATABASE", str(tmp_path / "test.db"))
    database.init_db()
    return tmp_path / "test.db"


@pytest.fixture
def app_module(db, tmp_path):
    import config
    config.UPLOAD_FOLDER = str(tmp_path / "uploads")
    if "app" in sys.modules:
        mod = sys.modules["app"]
    else:
        mod = importlib.import_module("app")
    mod.app.config["TESTING"] = True
    return mod


def login(client, user_id, role="user"):
    from auth import create_token
    client.set_cookie("token", create_token(user_id, role))


def finding(rule_id, resource, account=ACCOUNT, region=REGION, severity=None,
            issue=None, impact="impact"):
    """A finding dict shaped exactly like BaseScanner.run() output."""
    rule = get_rule(rule_id)
    service = rule["service"]
    digest = identity.fingerprint(account, service, region, rule_id, resource)
    return {
        "id": rule_id, "severity": severity or rule["severity"], "service": service,
        "issue": issue or rule["title"], "resource": resource, "impact": impact,
        "remediation": rule["remediation"], "region": region,
        "detected_at": "2026-12-10T00:00:00+00:00", "cis_control": rule["cis_control"],
        "finding_uid": identity.finding_uid(rule_id, digest), "fingerprint": digest,
        "account_id": account or "", "resource_id": identity.resource_id(resource),
        "remediation_detail": remediation_for(rule_id),
    }


def status(*ok, error=(), skipped=(), partial=()):
    """scanner_status dict. `partial` = ran but recorded errors."""
    st = {n: {"status": "ok", "message": "", "errors": [], "findings_count": 0} for n in ok}
    st.update({n: {"status": "error", "message": "", "errors": ["AccessDenied"],
                   "findings_count": 0} for n in error})
    st.update({n: {"status": "skipped", "message": "Service unavailable", "errors": [],
                   "findings_count": 0} for n in skipped})
    # A scanner that returns some findings but hit an error mid-way is "error".
    st.update({n: {"status": "error", "message": "", "errors": ["Throttling"],
                   "findings_count": 1} for n in partial})
    return st


def rows(sql, *params):
    with database.get_db() as conn:
        return [dict(r) for r in conn.execute(sql, params)]
