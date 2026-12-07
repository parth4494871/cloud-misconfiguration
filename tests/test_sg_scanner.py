from scanners.sg_scanner import SecurityGroupScanner
from tests.conftest import run, ids_for


def default_vpc_and_subnet(ec2):
    vpc = ec2.describe_vpcs(Filters=[{"Name": "isDefault", "Values": ["true"]}])["Vpcs"][0]
    subnet = ec2.describe_subnets(Filters=[{"Name": "vpc-id", "Values": [vpc["VpcId"]]}])[
        "Subnets"][0]
    return vpc["VpcId"], subnet["SubnetId"]


def test_failing_group(aws, client):
    ec2 = client("ec2")
    vpc_id, _ = default_vpc_and_subnet(ec2)
    gid = ec2.create_security_group(GroupName="bad-sg", Description="x", VpcId=vpc_id)["GroupId"]
    ec2.authorize_security_group_ingress(GroupId=gid, IpPermissions=[
        {"IpProtocol": "tcp", "FromPort": 22, "ToPort": 22, "IpRanges": [{"CidrIp": "0.0.0.0/0"}]},
        {"IpProtocol": "tcp", "FromPort": 6379, "ToPort": 6379,
         "Ipv6Ranges": [{"CidrIpv6": "::/0"}]},
        {"IpProtocol": "tcp", "FromPort": 1000, "ToPort": 2000,
         "IpRanges": [{"CidrIp": "0.0.0.0/0"}]},
        {"IpProtocol": "-1", "Ipv6Ranges": [{"CidrIpv6": "::/0"}]},
    ])
    _, findings = run(SecurityGroupScanner)
    found = ids_for(findings, "bad-sg")
    assert {"SG-PORT-22", "SG-PORT-6379", "SG-003", "SG-001", "SG-002"} <= found
    redis = next(f for f in findings if f["id"] == "SG-PORT-6379")
    assert "::/0" in redis["issue"]


def test_passing_group(aws, client):
    ec2 = client("ec2")
    vpc_id, subnet_id = default_vpc_and_subnet(ec2)
    gid = ec2.create_security_group(GroupName="good-sg", Description="x", VpcId=vpc_id)["GroupId"]
    ec2.authorize_security_group_ingress(GroupId=gid, IpPermissions=[
        {"IpProtocol": "tcp", "FromPort": 443, "ToPort": 443, "IpRanges": [{"CidrIp": "0.0.0.0/0"}]},
        {"IpProtocol": "tcp", "FromPort": 22, "ToPort": 22, "IpRanges": [{"CidrIp": "10.0.0.0/8"}]},
    ])
    ec2.create_network_interface(SubnetId=subnet_id, Groups=[gid])
    _, findings = run(SecurityGroupScanner)
    assert ids_for(findings, "good-sg") == set()
