"""Part B: persistent findings, occurrences and safe lifecycle transitions."""
import sqlite3
import threading
from unittest.mock import patch

import database
from lifecycle import record_scan, save_scan_with_lifecycle
from tests.lc_helpers import (ACCOUNT, OTHER_ACCOUNT, REGION, app_module, db,  # noqa: F401
                              finding, login, rows, status)

T = ["2026-12-10T0%d:00:00.000000+00:00" % h for h in range(10)]


def scan(findings, scanner_status, at, account=ACCOUNT, user_id=None):
    return save_scan_with_lifecycle(90, "A", findings, user_id=user_id,
                                    scanner_status=scanner_status, region=REGION,
                                    account_id=account, scanned_at=at)


def one(fp):
    (row,) = rows("SELECT * FROM findings WHERE fingerprint = ?", fp)
    return row


def occurrences(fp):
    return rows("""SELECT o.* FROM finding_occurrences o JOIN findings f ON f.id = o.finding_id
                   WHERE f.fingerprint = ? ORDER BY o.detected_at, o.id""", fp)


S3 = finding("S3-003", "bucket-a")


# 1 -------------------------------------------------------------------------
def test_first_detection_creates_new_finding(db):
    scan_id, summary = scan([S3], status("S3"), T[1])
    f = one(S3["fingerprint"])
    assert f["status"] == "NEW" and f["finding_uid"] == S3["finding_uid"]
    assert f["first_seen"] == f["last_seen"] == T[1] and f["resolved_at"] is None
    assert f["account_id"] == ACCOUNT and f["region"] == "global" and f["rule_id"] == "S3-003"
    assert summary["new"] == 1 and len(occurrences(S3["fingerprint"])) == 1


# 2 -------------------------------------------------------------------------
def test_repeated_detection_adds_occurrence_not_finding(db):
    scan([S3], status("S3"), T[1])
    scan([S3], status("S3"), T[2])
    assert len(rows("SELECT * FROM findings")) == 1
    f = one(S3["fingerprint"])
    assert f["status"] == "OPEN" and f["first_seen"] == T[1] and f["last_seen"] == T[2]
    assert [o["status_at_detection"] for o in occurrences(S3["fingerprint"])] == ["NEW", "OPEN"]


# 3 -------------------------------------------------------------------------
def test_complete_scan_without_issue_resolves_it(db):
    scan([S3], status("S3"), T[1])
    scan_id, summary = scan([], status("S3"), T[2])
    f = one(S3["fingerprint"])
    assert f["status"] == "RESOLVED" and f["resolved_at"] == T[2] and f["resolved_scan_id"] == scan_id
    assert summary["resolved"] == 1
    assert len(occurrences(S3["fingerprint"])) == 1  # history preserved


# 4 -------------------------------------------------------------------------
def test_resolved_finding_detected_again_is_reopened(db):
    scan([S3], status("S3"), T[1])
    scan([], status("S3"), T[2])
    scan([S3], status("S3"), T[3])
    f = one(S3["fingerprint"])
    assert f["status"] == "REOPENED" and f["resolved_at"] is None and f["last_seen"] == T[3]
    assert len(rows("SELECT * FROM findings")) == 1
    events = [e["event"] for e in rows("SELECT event FROM finding_events ORDER BY at")]
    assert events == ["NEW", "RESOLVED", "REOPENED"]
    scan([S3], status("S3"), T[4])
    assert one(S3["fingerprint"])["status"] == "OPEN"


# 5 -------------------------------------------------------------------------
def test_failed_scanner_does_not_resolve(db):
    scan([S3], status("S3"), T[1])
    scan([], status(error=["S3"]), T[2])
    assert one(S3["fingerprint"])["status"] == "NEW"


# 6 -------------------------------------------------------------------------
def test_partial_scanner_with_errors_does_not_resolve(db):
    other = finding("S3-003", "bucket-b")
    scan([S3, other], status("S3"), T[1])
    # S3 scanner saw bucket-b, then hit an error before reaching bucket-a.
    scan([other], status(partial=["S3"]), T[2])
    assert one(S3["fingerprint"])["status"] == "NEW"
    assert one(other["fingerprint"])["status"] == "OPEN"  # positive detection still counts


def test_ok_status_with_recorded_errors_is_not_complete(db):
    scan([S3], status("S3"), T[1])
    st = status("S3")
    st["S3"]["errors"] = ["AccessDenied"]
    scan([], st, T[2])
    assert one(S3["fingerprint"])["status"] == "NEW"


# 7 -------------------------------------------------------------------------
def test_skipped_scanner_does_not_resolve(db):
    rds = finding("RDS-003", "db1")
    scan([rds], status("RDS"), T[1])
    scan([], status(skipped=["RDS"]), T[2])
    assert one(rds["fingerprint"])["status"] == "NEW"


# 8 -------------------------------------------------------------------------
def test_unavailable_service_via_api_does_not_resolve(app_module):
    uid = database.create_user("u8", "u8@example.test", "x")
    scan([S3], status("S3"), T[1], user_id=uid)

    class Crashing:  # e.g. endpoint unreachable / AWS service down
        name = "S3"

        def run(self):
            raise ConnectionError("endpoint unavailable")

    class Healthy:
        name = "KMS"

        def run(self):
            return {"status": "ok", "message": "", "errors": [], "findings": []}

    client = app_module.app.test_client()
    login(client, uid)
    with patch("app.SCANNER_REGISTRY", [Crashing, Healthy]), \
            patch("app.get_account_id", return_value=ACCOUNT):
        resp = client.post("/api/scan")
    assert resp.status_code == 200
    body = resp.get_json()
    assert body["scanner_status"]["S3"]["status"] == "error"
    assert body["lifecycle"]["resolution_services"] == ["KMS"]
    assert one(S3["fingerprint"])["status"] == "NEW"


def test_unknown_account_disables_lifecycle(db):
    scan([S3], status("S3"), T[1])
    _, summary = scan([], status("S3"), T[2], account=None)
    assert summary["tracked"] is False
    assert one(S3["fingerprint"])["status"] == "NEW"


# 9 -------------------------------------------------------------------------
def test_services_resolve_independently(db):
    iam = finding("IAM-001", "alice")
    scan([S3, iam], status("S3", "IAM"), T[1])
    scan([], status("S3", error=["IAM"]), T[2])
    assert one(S3["fingerprint"])["status"] == "RESOLVED"
    assert one(iam["fingerprint"])["status"] == "NEW"


def test_accounts_and_regions_resolve_independently(db):
    other_acct = finding("S3-003", "bucket-a", account=OTHER_ACCOUNT)
    ebs_east = finding("EBS-004", "Region us-east-1")
    ebs_west = finding("EBS-004", "Region eu-west-1", region="eu-west-1")
    scan([S3, ebs_east], status("S3", "EBS"), T[1])
    scan([other_acct], status("S3"), T[2], account=OTHER_ACCOUNT)
    save_scan_with_lifecycle(90, "A", [ebs_west], scanner_status=status("EBS"),
                             region="eu-west-1", account_id=ACCOUNT, scanned_at=T[3])
    assert one(S3["fingerprint"])["status"] == "NEW"       # other account's scan
    assert one(ebs_east["fingerprint"])["status"] == "NEW"  # other region's scan
    assert len(rows("SELECT * FROM findings")) == 4


# 10 ------------------------------------------------------------------------
def test_historical_severity_and_evidence_are_preserved(db):
    first = finding("RDS-003", "db1", severity="HIGH", issue="Backups off", impact="old impact")
    later = finding("RDS-003", "db1", severity="LOW", issue="Backups still off", impact="new")
    scan([first], status("RDS"), T[1])
    scan([later], status("RDS"), T[2])
    o1, o2 = occurrences(first["fingerprint"])
    assert (o1["severity"], o1["issue"], o1["impact"]) == ("HIGH", "Backups off", "old impact")
    assert (o2["severity"], o2["issue"]) == ("LOW", "Backups still off")
    assert '"severity": "HIGH"' in o1["evidence"] and o1["remediation_detail"]


# 11 ------------------------------------------------------------------------
def test_concurrent_scans_do_not_duplicate_findings(db):
    errors = []

    def worker(i):
        try:
            scan([S3, finding("IAM-001", "bob")], status("S3", "IAM"), "2026-12-10T01:00:%02d.000000+00:00" % i)
        except Exception as exc:  # pragma: no cover - surfaced below
            errors.append(exc)

    threads = [threading.Thread(target=worker, args=(i,)) for i in range(8)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert not errors
    assert len(rows("SELECT * FROM findings")) == 2
    assert len(occurrences(S3["fingerprint"])) == 8


def test_reprocessing_same_scan_is_idempotent(db):
    scan_id, _ = scan([S3], status("S3"), T[1])
    with database.get_db() as conn:
        record_scan(conn, scan_id, ACCOUNT, REGION, [S3, S3], status("S3"), T[1])
    assert len(occurrences(S3["fingerprint"])) == 1 and one(S3["fingerprint"])["status"] == "NEW"


def test_out_of_order_older_scan_cannot_resolve_newer_detection(db):
    scan([S3], status("S3"), T[5])
    scan([], status("S3"), T[3])  # started earlier, finished later
    assert one(S3["fingerprint"])["status"] == "NEW"


def test_unique_constraint_on_fingerprint(db):
    scan([S3], status("S3"), T[1])
    conn = database.get_db()
    try:
        conn.execute("INSERT INTO findings (fingerprint, finding_uid, rule_id, service, resource_id, "
                     "account_id, region, status, first_seen, last_seen) "
                     "SELECT fingerprint, 'X', rule_id, service, resource_id, account_id, region, "
                     "status, first_seen, last_seen FROM findings")
        raise AssertionError("duplicate fingerprint accepted")
    except sqlite3.IntegrityError:
        pass
    finally:
        conn.close()


# 12 ------------------------------------------------------------------------
def test_migration_preserves_existing_history(tmp_path, monkeypatch):
    monkeypatch.setattr(database, "DATABASE", str(tmp_path / "legacy.db"))
    conn = sqlite3.connect(database.DATABASE)
    conn.execute('''CREATE TABLE scans (id INTEGER PRIMARY KEY AUTOINCREMENT, user_id INTEGER,
        score INTEGER, grade TEXT, findings TEXT, aws_endpoint TEXT,
        timestamp TEXT DEFAULT CURRENT_TIMESTAMP)''')
    legacy = '[{"id": "S3-003", "finding_uid": "FIND-S3-003-ABCD1234", "resource": "b"}]'
    conn.execute("INSERT INTO scans (score, grade, findings) VALUES (75, 'C', ?)", (legacy,))
    conn.commit()
    conn.close()
    database.init_db()
    scan([S3], status("S3"), T[1])
    database.init_db()  # re-running the migration is harmless
    old = database.get_scan_by_id(1)
    assert old["score"] == 75 and old["findings"] == legacy and old["account_id"] is None
    assert len(rows("SELECT * FROM findings")) == 1
    assert len(rows("SELECT * FROM scans")) == 2


# RBAC on the lifecycle API -----------------------------------------------------
def test_findings_api_respects_scan_ownership(app_module):
    owner = database.create_user("own", "own@example.test", "x")
    other = database.create_user("oth", "oth@example.test", "x")
    auditor = database.create_user("aud", "aud@example.test", "x", "auditor")
    scan([S3], status("S3"), T[1], user_id=owner)
    client = app_module.app.test_client()

    login(client, owner)
    assert client.get("/api/findings/summary").get_json()["counts"]["NEW"] == 1
    hist = client.get(f"/api/findings/{S3['finding_uid']}").get_json()
    assert len(hist["occurrences"]) == 1 and hist["events"][0]["event"] == "NEW"
    assert client.get("/findings").status_code == 200
    assert client.get(f"/findings/{S3['finding_uid']}").status_code == 200

    login(client, other)
    assert client.get("/api/findings").get_json()["findings"] == []
    assert client.get(f"/api/findings/{S3['finding_uid']}").status_code == 404

    login(client, auditor, "auditor")
    assert len(client.get("/api/findings?status=NEW").get_json()["findings"]) == 1
    assert client.get("/api/findings?status=BOGUS").status_code == 400
