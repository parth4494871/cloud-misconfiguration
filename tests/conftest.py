"""
Shared fixtures. Every scanner test runs against moto (in-memory AWS),
never LocalStack or a real account.
"""
import pytest
from moto import mock_aws

import aws_connection
from aws_connection import AWSConfig

REGION = "us-east-1"
REQUIRED_FIELDS = {"id", "severity", "service", "issue", "resource", "impact",
                   "remediation", "region", "detected_at", "cis_control"}


@pytest.fixture
def aws(monkeypatch):
    """Activate moto and point get_aws_config() (no Flask user) at it."""
    for key, value in {"AWS_ACCESS_KEY_ID": "testing", "AWS_SECRET_ACCESS_KEY": "testing",
                       "AWS_SECURITY_TOKEN": "testing", "AWS_SESSION_TOKEN": "testing",
                       "AWS_DEFAULT_REGION": REGION}.items():
        monkeypatch.setenv(key, value)
    # Outside a request, aws_connection looks up user id None.
    monkeypatch.setitem(aws_connection._user_configs, None, AWSConfig(
        mode="aws", aws_access_key="testing", aws_secret_key="testing",
        region=REGION, endpoint_url=None))
    with mock_aws():
        yield


@pytest.fixture
def client():
    def make(service):
        return aws_connection.get_boto3_client(service)
    return make


def run(scanner_class):
    """Run a scanner, assert schema + status, return (result, findings)."""
    result = scanner_class().run()
    assert result["status"] == "ok", result
    for finding in result["findings"]:
        assert REQUIRED_FIELDS <= finding.keys()
    return result, result["findings"]


def ids_for(findings, resource_fragment):
    return {f["id"] for f in findings if resource_fragment in f["resource"]}
