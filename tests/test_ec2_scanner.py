import scanners.ec2_scanner as ec2_scanner
from scanners.ec2_scanner import EC2Scanner
from tests.conftest import run, ids_for


def image_id(ec2):
    return ec2.describe_images(Owners=["amazon"])["Images"][0]["ImageId"]


def launch(ec2, name, **kwargs):
    return ec2.run_instances(
        ImageId=image_id(ec2), MinCount=1, MaxCount=1, InstanceType="t3.micro",
        TagSpecifications=[{"ResourceType": "instance",
                            "Tags": [{"Key": "Name", "Value": name}]}],
        **kwargs)["Instances"][0]["InstanceId"]


def private_subnet(ec2):
    vpc = ec2.create_vpc(CidrBlock="10.20.0.0/16")["Vpc"]["VpcId"]
    return ec2.create_subnet(VpcId=vpc, CidrBlock="10.20.1.0/24")["Subnet"]["SubnetId"]


def test_failing_instance(aws, client):
    ec2 = client("ec2")
    # Default VPC subnets auto-assign a public IP; IMDSv1 left allowed.
    instance_id = launch(ec2, "bad-instance",
                         MetadataOptions={"HttpTokens": "optional", "HttpEndpoint": "enabled"})
    _, findings = run(EC2Scanner)
    assert ids_for(findings, "bad-instance") == {"EC2-001", "EC2-002"}

    imds = next(f for f in findings if f["id"] == "EC2-001")
    assert imds["service"] == "EC2"
    assert imds["resource_id"] == instance_id
    assert imds["evidence"]["HttpTokens"] == "optional"
    assert imds["evidence"]["InstanceId"] == instance_id

    public = next(f for f in findings if f["id"] == "EC2-002")
    assert public["evidence"]["PublicIpAddress"]
    assert public["evidence"]["PublicIpAddress"] in public["issue"]


def test_private_instance_has_no_public_ip_finding(aws, client):
    ec2 = client("ec2")
    launch(ec2, "private-instance", SubnetId=private_subnet(ec2))
    _, findings = run(EC2Scanner)
    assert "EC2-002" not in ids_for(findings, "private-instance")


class StubEC2:
    """moto 5.0 ignores instance metadata options, so stub describe_instances."""

    def __init__(self, *instances):
        self.instances = list(instances)

    def can_paginate(self, _operation):
        return False

    def describe_instances(self, **_kwargs):
        return {"Reservations": [{"Instances": self.instances}]}


def stub(monkeypatch, *instances):
    monkeypatch.setattr(ec2_scanner, "get_boto3_client", lambda _service: StubEC2(*instances))


def test_passing_instance(aws, monkeypatch):
    stub(monkeypatch, {"InstanceId": "i-0good", "State": {"Name": "running"},
                       "MetadataOptions": {"HttpTokens": "required",
                                           "HttpEndpoint": "enabled"}})
    _, findings = run(EC2Scanner)
    assert findings == []


def test_stopped_instance_is_still_checked(aws, monkeypatch):
    stub(monkeypatch, {"InstanceId": "i-0stopped", "State": {"Name": "stopped"},
                       "MetadataOptions": {"HttpTokens": "optional",
                                           "HttpEndpoint": "enabled"}})
    _, findings = run(EC2Scanner)
    assert [f["id"] for f in findings] == ["EC2-001"]
    assert findings[0]["evidence"]["State"] == "stopped"


def test_terminated_instances_are_ignored(aws, client):
    ec2 = client("ec2")
    instance_id = launch(ec2, "gone-instance")
    ec2.terminate_instances(InstanceIds=[instance_id])
    _, findings = run(EC2Scanner)
    assert ids_for(findings, "gone-instance") == set()


def test_disabled_metadata_endpoint_is_not_flagged(aws, monkeypatch):
    """HttpEndpoint disabled: IMDS is unreachable, so optional tokens do not matter."""
    stub(monkeypatch, {"InstanceId": "i-0noimds", "State": {"Name": "running"},
                       "MetadataOptions": {"HttpTokens": "optional",
                                           "HttpEndpoint": "disabled"}})
    _, findings = run(EC2Scanner)
    assert findings == []
