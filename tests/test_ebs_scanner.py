from scanners.ebs_scanner import EBSScanner
from tests.conftest import run, ids_for
import aws_connection
import scanners.ebs_scanner as ebs_scanner
from aws_connection import AWSConfig

AZ = "us-east-1a"


def tag(name):
    return [{"ResourceType": "volume", "Tags": [{"Key": "Name", "Value": name}]}]


def test_failing_resources(aws, client):
    ec2 = client("ec2")
    vol = ec2.create_volume(AvailabilityZone=AZ, Size=1, Encrypted=False,
                            TagSpecifications=tag("bad-vol"))["VolumeId"]
    snap = ec2.create_snapshot(VolumeId=vol, TagSpecifications=[{
        "ResourceType": "snapshot", "Tags": [{"Key": "Name", "Value": "bad-snap"}]}])["SnapshotId"]
    ec2.modify_snapshot_attribute(SnapshotId=snap, Attribute="createVolumePermission",
                                  OperationType="add", GroupNames=["all"])
    _, findings = run(EBSScanner)
    assert "EBS-001" in ids_for(findings, "bad-vol")
    assert {"EBS-002", "EBS-003"} <= ids_for(findings, "bad-snap")
    assert "EBS-004" in {f["id"] for f in findings}


def test_passing_resources(aws, client):
    ec2 = client("ec2")
    ec2.enable_ebs_encryption_by_default()
    vol = ec2.create_volume(AvailabilityZone=AZ, Size=1, Encrypted=True,
                            TagSpecifications=tag("good-vol"))["VolumeId"]
    ec2.create_snapshot(VolumeId=vol, TagSpecifications=[{
        "ResourceType": "snapshot", "Tags": [{"Key": "Name", "Value": "good-snap"}]}])
    _, findings = run(EBSScanner)
    # moto pre-populates unencrypted AMI snapshots; judge only our resources.
    assert ids_for(findings, "good-") == set()
    assert "EBS-004" not in {f["id"] for f in findings}


def test_localstack_filters_snapshots_from_other_accounts(aws, monkeypatch):
    """LocalStack may ignore OwnerIds=['self']; enforce the STS account locally."""
    monkeypatch.setitem(aws_connection._user_configs, None, AWSConfig(
        mode="localstack", aws_access_key="test", aws_secret_key="test",
        region="us-east-1", endpoint_url="http://localhost:4566"))

    class Paginator:
        def paginate(self, **_kwargs):
            return [{"Snapshots": [
                {"SnapshotId": "snap-local", "OwnerId": "000000000000", "Encrypted": False},
                {"SnapshotId": "snap-external", "OwnerId": "591542846629", "Encrypted": False},
            ]}]

    class EC2:
        def get_ebs_encryption_by_default(self):
            return {"EbsEncryptionByDefault": True}

        def get_paginator(self, operation):
            return Paginator()

        def describe_snapshot_attribute(self, **_kwargs):
            return {"CreateVolumePermissions": []}

    class STS:
        def get_caller_identity(self):
            return {"Account": "000000000000"}

    monkeypatch.setattr(ebs_scanner, "get_boto3_client",
                        lambda service: STS() if service == "sts" else EC2())

    _, findings = run(EBSScanner)
    assert "EBS-003" in ids_for(findings, "snap-local")
    assert ids_for(findings, "snap-external") == set()
