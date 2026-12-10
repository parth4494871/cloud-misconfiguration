"""Part B: stable finding identity (fingerprint + finding_uid)."""
import re

from scanners import identity
from scanners.base import BaseScanner
from tests.lc_helpers import ACCOUNT, OTHER_ACCOUNT

FP = identity.fingerprint


def test_same_rule_and_resource_gives_same_fingerprint():
    a = FP(ACCOUNT, "EBS", "us-east-1", "EBS-001", "vol-1")
    b = FP(ACCOUNT, "EBS", "us-east-1", "EBS-001", "vol-1")
    assert a == b and len(a) == 64 and re.fullmatch(r"[0-9a-f]{64}", a)


def test_different_resources_differ():
    assert FP(ACCOUNT, "EBS", "us-east-1", "EBS-001", "vol-1") != \
        FP(ACCOUNT, "EBS", "us-east-1", "EBS-001", "vol-2")


def test_different_rules_on_same_resource_differ():
    assert FP(ACCOUNT, "RDS", "us-east-1", "RDS-003", "db1") != \
        FP(ACCOUNT, "RDS", "us-east-1", "RDS-006", "db1")


def test_different_accounts_differ():
    assert FP(ACCOUNT, "S3", "us-east-1", "S3-003", "b") != \
        FP(OTHER_ACCOUNT, "S3", "us-east-1", "S3-003", "b")


def test_different_regions_differ_for_regional_services():
    assert FP(ACCOUNT, "EBS", "us-east-1", "EBS-004", "Region x") != \
        FP(ACCOUNT, "EBS", "eu-west-1", "EBS-004", "Region x")


def test_global_services_ignore_configured_region():
    assert FP(ACCOUNT, "IAM", "us-east-1", "IAM-001", "alice") == \
        FP(ACCOUNT, "IAM", "eu-west-1", "IAM-001", "alice")
    assert identity.scope_region("S3", "eu-west-1") == "global"


def test_renaming_a_name_tag_keeps_identity():
    assert FP(ACCOUNT, "Security Groups", "us-east-1", "SG-PORT-22", "web (sg-0abc)") == \
        FP(ACCOUNT, "Security Groups", "us-east-1", "SG-PORT-22", "renamed (sg-0abc)")
    assert identity.resource_id("alias/app (1234-abcd)") == "1234-abcd"
    assert identity.resource_id("bucket-name") == "bucket-name"


def test_missing_resource_is_handled():
    assert identity.resource_id(None) == identity.UNKNOWN_RESOURCE
    assert identity.resource_id("  ") == identity.UNKNOWN_RESOURCE
    assert len(FP(ACCOUNT, "S3", "r", "S3-001", None)) == 64


def test_uid_format_is_backward_compatible_and_longer():
    uid = identity.finding_uid("S3-002", FP(ACCOUNT, "S3", "r", "S3-002", "b"))
    assert re.fullmatch(r"FIND-S3-002-[0-9A-F]{12}", uid)


class _Stub(BaseScanner):
    name = "EBS"

    def __init__(self, account_id=None, resource="vol-1", severity="HIGH", issue=None):
        self.account_id = account_id
        self.config = {"region": "us-east-1", "mode": "aws"}
        self.region = "us-east-1"
        self.findings, self.errors = [], []
        self._resource, self._severity, self._issue = resource, severity, issue

    def scan(self):
        self.add_finding("EBS-001", self._resource, issue=self._issue)
        self.findings[-1]["severity"] = self._severity


def test_scanner_uid_is_deterministic_and_ignores_volatile_fields():
    one = _Stub(ACCOUNT).run()["findings"][0]
    two = _Stub(ACCOUNT, severity="LOW", issue="Reworded").run()["findings"][0]
    assert one["finding_uid"] == two["finding_uid"]
    assert one["fingerprint"] == two["fingerprint"]
    assert one["detected_at"] != "" and one["account_id"] == ACCOUNT
    other = _Stub(OTHER_ACCOUNT).run()["findings"][0]
    assert other["fingerprint"] != one["fingerprint"]
