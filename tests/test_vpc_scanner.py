from scanners.vpc_scanner import VPCScanner
from tests.conftest import run


def default_vpc(ec2):
    return ec2.describe_vpcs(Filters=[{"Name": "isDefault", "Values": ["true"]}])["Vpcs"][0]["VpcId"]


def test_default_vpc_in_use_without_flow_logs(aws, client):
    ec2 = client("ec2")
    vpc_id = default_vpc(ec2)
    subnet = ec2.describe_subnets(Filters=[{"Name": "vpc-id", "Values": [vpc_id]}])["Subnets"][0]
    ec2.create_network_interface(SubnetId=subnet["SubnetId"])
    _, findings = run(VPCScanner)
    assert {(f["id"], f["resource"]) for f in findings} == {
        ("VPC-001", vpc_id), ("VPC-002", vpc_id)}


def test_passing_vpc(aws, client):
    ec2 = client("ec2")
    client("s3").create_bucket(Bucket="flow-logs")
    vpc_ids = [v["VpcId"] for v in ec2.describe_vpcs()["Vpcs"]]
    ec2.create_flow_logs(ResourceIds=vpc_ids, ResourceType="VPC", TrafficType="ALL",
                         LogDestinationType="s3", LogDestination="arn:aws:s3:::flow-logs")
    _, findings = run(VPCScanner)
    assert findings == []  # default VPC exists but is unused, and has flow logs
