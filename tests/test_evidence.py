"""Evidence: each finding carries the AWS configuration that triggered it."""
import json
from datetime import datetime, timedelta, timezone

from moto.core import DEFAULT_ACCOUNT_ID
from moto.iam.models import iam_backends

from lifecycle import save_scan_with_lifecycle
from scanners.base import BaseScanner, clean_evidence
from scanners.iam_scanner import IAMScanner
from scanners.registry import SCANNER_REGISTRY
from scanners.s3_scanner import S3Scanner
from scanners.sg_scanner import SecurityGroupScanner
from tests.conftest import run
from tests.lc_helpers import ACCOUNT, db, finding, rows, status  # noqa: F401 (fixture)


def by_id(findings, rule_id, fragment=""):
    return next(f for f in findings if f["id"] == rule_id and fragment in f["resource"])


def test_ssh_open_to_internet_records_protocol_port_and_source(aws, client):
    ec2 = client("ec2")
    vpc = ec2.describe_vpcs(Filters=[{"Name": "isDefault", "Values": ["true"]}])["Vpcs"][0]
    gid = ec2.create_security_group(GroupName="ssh-sg", Description="x",
                                    VpcId=vpc["VpcId"])["GroupId"]
    ec2.authorize_security_group_ingress(GroupId=gid, IpPermissions=[
        {"IpProtocol": "tcp", "FromPort": 22, "ToPort": 22,
         "IpRanges": [{"CidrIp": "0.0.0.0/0"}]}])
    _, findings = run(SecurityGroupScanner)
    ev = by_id(findings, "SG-PORT-22", "ssh-sg")["evidence"]
    assert ev == {"GroupId": gid, "Direction": "inbound", "IpProtocol": "tcp",
                  "FromPort": 22, "ToPort": 22, "CidrIp": "0.0.0.0/0", "Port": 22}


def test_ipv6_source_and_all_traffic_rule(aws, client):
    ec2 = client("ec2")
    vpc = ec2.describe_vpcs(Filters=[{"Name": "isDefault", "Values": ["true"]}])["Vpcs"][0]
    gid = ec2.create_security_group(GroupName="all-sg", Description="x",
                                    VpcId=vpc["VpcId"])["GroupId"]
    ec2.authorize_security_group_ingress(GroupId=gid, IpPermissions=[
        {"IpProtocol": "-1", "Ipv6Ranges": [{"CidrIpv6": "::/0"}]}])
    _, findings = run(SecurityGroupScanner)
    ev = by_id(findings, "SG-001", "all-sg")["evidence"]
    assert ev["CidrIpv6"] == "::/0" and ev["IpProtocol"] == "all (-1)"
    assert ev["FromPort"] is None


def test_s3_evidence_shows_bucket_settings(aws, client):
    s3 = client("s3")
    s3.create_bucket(Bucket="evidence-bucket")
    s3.put_bucket_acl(Bucket="evidence-bucket", ACL="public-read")
    _, findings = run(S3Scanner)
    acl = by_id(findings, "S3-001", "evidence-bucket")["evidence"]
    assert acl["Grants"][0]["Grantee"].endswith("/global/AllUsers")
    assert acl["Grants"][0]["Permission"] == "READ"
    versioning = by_id(findings, "S3-003", "evidence-bucket")["evidence"]
    assert versioning == {"Status": "not set (never enabled)"}
    assert by_id(findings, "S3-006", "evidence-bucket")["evidence"] == {"LoggingEnabled": None}


def test_old_access_key_evidence_is_json_safe(aws, client):
    iam = client("iam")
    iam.create_user(UserName="old-key-user")
    key_id = iam.create_access_key(UserName="old-key-user")["AccessKey"]["AccessKeyId"]
    # moto stamps keys "now"; age the key in the backend.
    user = iam_backends[DEFAULT_ACCOUNT_ID]["global"].users["old-key-user"]
    created = datetime.now(timezone.utc) - timedelta(days=240)
    user.access_keys[0].create_date = created.replace(tzinfo=None)
    _, findings = run(IAMScanner)
    ev = by_id(findings, "IAM-002", "old-key-user")["evidence"]
    assert ev["AccessKeyId"] == key_id
    assert ev["age_days"] >= 239 and ev["max_age_days"] == 90
    assert isinstance(ev["CreateDate"], str)
    json.dumps(findings)  # the whole scan result must serialise


def test_clean_evidence_converts_unknown_types():
    when = datetime(2026, 1, 2, 3, 4, 5)
    out = clean_evidence({"at": when, "items": ({"x": when},), "n": None, "obj": object})
    assert out["at"] == "2026-01-02T03:04:05+00:00"
    assert out["items"] == [{"x": "2026-01-02T03:04:05+00:00"}]
    assert out["n"] is None and isinstance(out["obj"], str)


def test_findings_without_evidence_get_an_empty_dict(aws):
    class Legacy(BaseScanner):
        name = "Legacy"

        def scan(self):
            self.findings.append({"id": "VPC-002", "severity": "MEDIUM", "service": "VPC",
                                  "issue": "x", "resource": "vpc-1", "impact": "",
                                  "remediation": "y"})

    result = Legacy().run()
    assert result["status"] == "ok" and result["findings"][0]["evidence"] == {}


def test_every_registered_scanner_records_evidence(aws, client):
    """Any finding a scanner emits against a fresh account carries evidence."""
    for scanner_class in SCANNER_REGISTRY:
        result = scanner_class().run()
        for f in result["findings"]:
            assert f["evidence"], f"{f['id']} has no evidence"


def test_lifecycle_keeps_evidence_per_occurrence(db):  # noqa: F811
    first = finding("SG-PORT-22", "web (sg-1)")
    first["evidence"] = {"IpProtocol": "tcp", "Port": 22, "CidrIp": "0.0.0.0/0"}
    later = dict(first, evidence={"IpProtocol": "tcp", "Port": 22, "CidrIpv6": "::/0"})
    save_scan_with_lifecycle(50, "D", [first], scanner_status=status("Security Groups"),
                             region="us-east-1", account_id=ACCOUNT,
                             scanned_at="2026-12-01T00:00:00.000000+00:00")
    save_scan_with_lifecycle(50, "D", [later], scanner_status=status("Security Groups"),
                             region="us-east-1", account_id=ACCOUNT,
                             scanned_at="2026-12-02T00:00:00.000000+00:00")
    stored = [json.loads(r["evidence"])["config"]
              for r in rows("SELECT evidence FROM finding_occurrences ORDER BY scan_id")]
    assert stored[0]["CidrIp"] == "0.0.0.0/0"
    assert stored[1]["CidrIpv6"] == "::/0"
