from scanners.ebs_scanner import EBSScanner
from tests.conftest import run, ids_for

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
