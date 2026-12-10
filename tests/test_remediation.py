"""Part A: structured remediation for every rule, returned by the backend and rendered by the UI."""
import json
import shutil
import subprocess
from pathlib import Path

import pytest

import database
from scanners.remediation import REMEDIATION, remediation_for
from scanners.rules import RULES
from scanners.s3_scanner import S3Scanner
from tests.conftest import run
from tests.lc_helpers import ACCOUNT, app_module, db, finding, login, status  # noqa: F401

ROOT = Path(__file__).resolve().parent.parent


# 1. Every rule has guidance -------------------------------------------------
@pytest.mark.parametrize("rule_id", sorted(RULES))
def test_every_rule_has_complete_remediation(rule_id):
    r = remediation_for(rule_id)
    assert r is not None, rule_id
    assert len(r["summary"]) > 40
    assert len(r["steps"]) >= 2 and all(s.strip() for s in r["steps"])
    assert r["verify"] and any("scan" in v.lower() or "confirm" in v.lower() for v in r["verify"])
    assert r["references"] and all(u.startswith("https://docs.aws.amazon.com/") for u in r["references"])
    cis = RULES[rule_id][3]
    assert (cis in r["cis"]) if cis else r["cis"] == ""


def test_catalogue_and_remediation_cover_same_rules():
    assert set(REMEDIATION) == set(RULES)


# 3. Rule-specific, not generic ---------------------------------------------
def test_each_rule_gets_distinct_guidance():
    summaries = [REMEDIATION[r]["summary"] for r in RULES]
    assert len(set(summaries)) == len(summaries)
    steps = {r: tuple(REMEDIATION[r]["steps"]) for r in RULES}
    assert len(set(steps.values())) == len(steps)


def test_guidance_mentions_the_rule_specifics():
    assert "22" in " ".join(REMEDIATION["SG-PORT-22"]["steps"])
    assert "Session Manager" in REMEDIATION["SG-PORT-22"]["summary"]
    assert "3389" in " ".join(REMEDIATION["SG-PORT-3389"]["steps"])
    assert "enable-key-rotation" in " ".join(REMEDIATION["KMS-001"]["steps"])
    assert "root" in REMEDIATION["IAM-006"]["summary"].lower()


def test_remediation_is_guidance_only():
    """Scanner stays detection-only: nothing in the module calls AWS."""
    src = (ROOT / "scanners" / "remediation.py").read_text(encoding="utf-8")
    assert "boto3" not in src and "get_boto3_client" not in src


# 2. Returned by the backend --------------------------------------------------
def test_scanner_output_carries_structured_remediation(aws, client):
    client("s3").create_bucket(Bucket="plain-bucket")
    _, findings = run(S3Scanner)
    assert findings
    for f in findings:
        assert f["remediation"]
        assert f["remediation_detail"]["steps"] == REMEDIATION[f["id"]]["steps"]


def test_scan_api_returns_remediation(app_module):
    from lifecycle import save_scan_with_lifecycle
    uid = database.create_user("u", "u@example.test", "x")
    scan_id, _ = save_scan_with_lifecycle(80, "B", [finding("SG-PORT-22", "web (sg-1)")],
                                          user_id=uid, scanner_status=status("Security Groups"),
                                          region="us-east-1", account_id=ACCOUNT)
    client = app_module.app.test_client()
    login(client, uid)
    data = client.get(f"/api/scans/{scan_id}").get_json()
    f = data["findings"][0]
    assert f["remediation_detail"]["steps"] == REMEDIATION["SG-PORT-22"]["steps"]
    assert f["lifecycle"]["status"] == "NEW"


# 4. Old findings without remediation ----------------------------------------
def test_old_scan_without_remediation_or_lifecycle_still_loads(app_module):
    uid = database.create_user("old", "old@example.test", "x")
    legacy = [{"id": "S3-003", "severity": "MEDIUM", "service": "S3", "issue": "Versioning off",
               "resource": "legacy", "impact": "", "region": "us-east-1",
               "detected_at": "2025-01-01T00:00:00"}]  # no remediation, uid, fingerprint
    scan_id = database.save_scan(70, "C", legacy, user_id=uid)
    client = app_module.app.test_client()
    login(client, uid)
    resp = client.get(f"/api/scans/{scan_id}")
    assert resp.status_code == 200
    data = resp.get_json()
    assert data["findings"][0]["resource"] == "legacy"
    assert "lifecycle" not in data["findings"][0]
    assert data["resolved_findings"] == []
    assert client.get(f"/scan/{scan_id}").status_code == 200


# 4 + 5. UI rendering (runs the real core.js helpers in Node) ----------------
NODE = shutil.which("node")


def _render(findings):
    script = (ROOT / "static" / "js" / "core.js").read_text(encoding="utf-8")
    stub = "globalThis.document = { addEventListener() {}, querySelector() { return null; }, querySelectorAll() { return []; } };\n"
    harness = stub + script + """
const out = JSON.parse(process.argv[1]).map((f) => ({ html: remediationHtml(f), text: remediationText(f),
  chip: statusChip(f.lifecycle && f.lifecycle.status) }));
console.log(JSON.stringify(out));"""
    res = subprocess.run([NODE, "-e", harness, json.dumps(findings)],
                         capture_output=True, text=True, timeout=30)
    assert res.returncode == 0, res.stderr
    return json.loads(res.stdout)


@pytest.mark.skipif(not NODE, reason="node not installed")
def test_ui_renders_structured_remediation_and_falls_back():
    new = finding("SG-PORT-22", "web (sg-1)")
    new["lifecycle"] = {"status": "REOPENED"}
    old_with_text = {"remediation": "Enable bucket versioning."}
    old_without = {}
    rich, plain, empty = _render([new, old_with_text, old_without])
    for step in REMEDIATION["SG-PORT-22"]["steps"]:
        assert step.replace("'", "&#39;").replace('"', "&quot;") in rich["html"]
    assert "Verify the fix" in rich["html"] and "docs.aws.amazon.com" in rich["html"]
    assert "1. " in rich["text"] and "Verify:" in rich["text"]
    assert "st-REOPENED" in rich["chip"]
    assert "Enable bucket versioning." in plain["html"] and "<ol>" not in plain["html"]
    assert plain["text"] == "Enable bucket versioning."
    assert "No remediation text recorded." in empty["html"] and empty["chip"] == ""


@pytest.mark.skipif(not NODE, reason="node not installed")
def test_ui_escapes_and_drops_unsafe_reference_urls():
    f = {"remediation": "x", "remediation_detail": {"summary": "<img src=x onerror=alert(1)>",
         "steps": ["<b>a</b>"], "verify": [], "references": ["javascript:alert(1)"], "cis": ""}}
    (out,) = _render([f])
    assert "<img" not in out["html"] and "<b>a</b>" not in out["html"]
    assert "javascript:" not in out["html"]


def test_scan_detail_view_uses_remediation_renderer():
    js = (ROOT / "static" / "js" / "scan_detail.js").read_text(encoding="utf-8")
    assert "remediationHtml(f)" in js and "remediationText(f)" in js and "lifecycleHtml(f)" in js
