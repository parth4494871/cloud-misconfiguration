import json
from datetime import datetime, timedelta, timezone
from unittest.mock import patch

import aws_connection
from scanners import iam_scanner
from scanners.iam_scanner import IAMScanner, has_full_wildcard
from tests.conftest import run, ids_for

WILDCARD = json.dumps({"Version": "2012-10-17", "Statement": [
    {"Effect": "Allow", "Action": "*", "Resource": "*"}]})
NARROW = json.dumps({"Version": "2012-10-17", "Statement": [
    {"Effect": "Allow", "Action": "s3:GetObject", "Resource": "arn:aws:s3:::x/*"}]})


class SummaryOverride:
    """Wrap a moto IAM client, overriding the root account summary."""
    def __init__(self, real, summary):
        self._real, self._summary = real, summary

    def get_account_summary(self):
        return {"SummaryMap": self._summary}

    def __getattr__(self, name):
        return getattr(self._real, name)


def scanner_with_root(summary):
    real = aws_connection.get_boto3_client("iam")
    return patch.object(iam_scanner, "get_boto3_client",
                        lambda service: SummaryOverride(real, summary))


def test_failing_account(aws, client):
    iam = client("iam")
    iam.create_user(UserName="bad-user")
    # moto does not load AWS managed policies; a same-named one is equivalent
    # for the scanner, which matches on PolicyName.
    admin = iam.create_policy(PolicyName="AdministratorAccess", PolicyDocument=NARROW)
    iam.attach_user_policy(UserName="bad-user", PolicyArn=admin["Policy"]["Arn"])
    iam.put_user_policy(UserName="bad-user", PolicyName="all", PolicyDocument=WILDCARD)
    iam.update_account_password_policy(MinimumPasswordLength=8)
    with scanner_with_root({"AccountAccessKeysPresent": 1, "AccountMFAEnabled": 0}):
        _, findings = run(IAMScanner)
    assert {"IAM-001", "IAM-003", "IAM-009"} <= ids_for(findings, "bad-user")
    assert "IAM-005" in {f["id"] for f in findings}
    assert {"IAM-006", "IAM-007"} <= ids_for(findings, "root")


def test_missing_password_policy(aws):
    with scanner_with_root({"AccountAccessKeysPresent": 0, "AccountMFAEnabled": 1}):
        _, findings = run(IAMScanner)
    assert [f["id"] for f in findings] == ["IAM-004"]


def test_passing_account(aws, client):
    iam = client("iam")
    iam.update_account_password_policy(
        MinimumPasswordLength=14, PasswordReusePrevention=24,
        RequireUppercaseCharacters=True, RequireLowercaseCharacters=True,
        RequireNumbers=True, RequireSymbols=True)
    iam.create_user(UserName="good-user")
    iam.put_user_policy(UserName="good-user", PolicyName="narrow", PolicyDocument=NARROW)
    serial = iam.create_virtual_mfa_device(VirtualMFADeviceName="good-user")[
        "VirtualMFADevice"]["SerialNumber"]
    iam.enable_mfa_device(UserName="good-user", SerialNumber=serial,
                          AuthenticationCode1="123456", AuthenticationCode2="654321")
    iam.create_access_key(UserName="good-user")
    with scanner_with_root({"AccountAccessKeysPresent": 0, "AccountMFAEnabled": 1}):
        _, findings = run(IAMScanner)
    assert findings == []


def test_unused_credentials(aws, client):
    iam = client("iam")
    iam.create_user(UserName="stale-user")
    key = iam.create_access_key(UserName="stale-user")["AccessKey"]
    old = datetime.now(timezone.utc) - timedelta(days=60)
    scanner = IAMScanner()
    scanner.check_unused_credentials(_KeyAge(iam, key["AccessKeyId"], old),
                                     {"UserName": "stale-user"})
    assert [f["id"] for f in scanner.findings] == ["IAM-008"]
    assert "never used 60 days" in scanner.findings[0]["issue"]


class _KeyAge:
    """moto stamps keys with 'now'; pretend this one is older."""
    def __init__(self, real, key_id, created):
        self._real, self._key_id, self._created = real, key_id, created

    def list_access_keys(self, UserName):
        keys = self._real.list_access_keys(UserName=UserName)
        for k in keys["AccessKeyMetadata"]:
            if k["AccessKeyId"] == self._key_id:
                k["CreateDate"] = self._created
        return keys

    def get_access_key_last_used(self, AccessKeyId):
        return {"AccessKeyLastUsed": {}}


def test_wildcard_detection():
    assert has_full_wildcard(json.loads(WILDCARD))
    assert has_full_wildcard({"Statement": {"Effect": "Allow", "Action": ["*:*"],
                                            "Resource": ["*"]}})
    assert not has_full_wildcard(json.loads(NARROW))
    assert not has_full_wildcard({"Statement": [{"Effect": "Deny", "Action": "*",
                                                 "Resource": "*"}]})
