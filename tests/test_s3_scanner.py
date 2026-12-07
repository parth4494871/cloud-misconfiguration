import json
from unittest.mock import patch

from scanners import s3_scanner

from scanners.s3_scanner import S3Scanner
from tests.conftest import run, ids_for


def make_bad_bucket(s3):
    s3.create_bucket(Bucket="bad-bucket")
    s3.put_bucket_policy(Bucket="bad-bucket", Policy=json.dumps({
        "Version": "2012-10-17", "Statement": [{
            "Effect": "Allow", "Principal": "*", "Action": "s3:GetObject",
            "Resource": "arn:aws:s3:::bad-bucket/*"}]}))


def make_good_bucket(s3):
    s3.create_bucket(Bucket="good-logs")
    s3.create_bucket(Bucket="good-bucket")
    s3.put_bucket_versioning(Bucket="good-bucket",
                             VersioningConfiguration={"Status": "Enabled"})
    s3.put_bucket_encryption(Bucket="good-bucket", ServerSideEncryptionConfiguration={
        "Rules": [{"ApplyServerSideEncryptionByDefault": {"SSEAlgorithm": "AES256"}}]})
    s3.put_public_access_block(Bucket="good-bucket", PublicAccessBlockConfiguration={
        "BlockPublicAcls": True, "IgnorePublicAcls": True,
        "BlockPublicPolicy": True, "RestrictPublicBuckets": True})
    s3.put_bucket_acl(Bucket="good-logs", ACL="log-delivery-write")
    s3.put_bucket_logging(Bucket="good-bucket", BucketLoggingStatus={
        "LoggingEnabled": {"TargetBucket": "good-logs", "TargetPrefix": "good/"}})


def test_failing_bucket(aws, client):
    s3 = client("s3")
    make_bad_bucket(s3)
    _, findings = run(S3Scanner)
    found = ids_for(findings, "bad-bucket")
    assert {"S3-002", "S3-003", "S3-005", "S3-006"} <= found
    bpa = next(f for f in findings if f["id"] == "S3-005")
    assert bpa["cis_control"] == "2.1.5"


def test_public_acl(aws, client):
    s3 = client("s3")
    s3.create_bucket(Bucket="acl-bucket", ACL="public-read")
    _, findings = run(S3Scanner)
    assert "S3-001" in ids_for(findings, "acl-bucket")


def test_versioned_without_mfa_delete(aws, client):
    s3 = client("s3")
    s3.create_bucket(Bucket="versioned")
    s3.put_bucket_versioning(Bucket="versioned",
                             VersioningConfiguration={"Status": "Enabled"})
    _, findings = run(S3Scanner)
    found = ids_for(findings, "versioned")
    assert "S3-007" in found and "S3-003" not in found


class MfaDeleteOn:
    """moto does not persist MFADelete; report it as enabled."""
    def __init__(self, real):
        self._real = real

    def get_bucket_versioning(self, Bucket):
        return {**self._real.get_bucket_versioning(Bucket=Bucket), "MFADelete": "Enabled"}

    def __getattr__(self, name):
        return getattr(self._real, name)


def test_passing_bucket(aws, client):
    real = client("s3")
    make_good_bucket(real)
    with patch.object(s3_scanner, "get_boto3_client", lambda service: MfaDeleteOn(real)):
        _, findings = run(S3Scanner)
    assert ids_for(findings, "good-bucket") == set()
