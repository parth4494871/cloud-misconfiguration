
from aws_connection import get_boto3_client
from scanners.base import BaseScanner, collect
from scanners.ebs_scanner import _label


# Instances in these states have no running metadata service or address
# worth reporting; "stopped" instances keep their settings and are checked.

SKIPPED_STATES = {"terminated", "shutting-down"}


class EC2Scanner(BaseScanner):

    name = "EC2"
    aws_service = "ec2"

    def scan(self):

        ec2 = get_boto3_client("ec2")

        reservations = collect(ec2, "describe_instances", "Reservations")

        for reservation in reservations:

            for instance in reservation.get("Instances", []):

                state = (instance.get("State") or {}).get("Name", "")

                if state in SKIPPED_STATES:

                    continue

                self.check_instance(instance, state)


    def check_instance(self, instance, state):

        instance_id = instance["InstanceId"]
        resource = _label(instance, "InstanceId")


        # CHECK 1: IMDSv2 not enforced

        options = instance.get("MetadataOptions") or {}

        tokens = options.get("HttpTokens", "optional")
        endpoint = options.get("HttpEndpoint", "enabled")

        # With the endpoint disabled there is no metadata service to abuse.

        if tokens != "required" and endpoint != "disabled":

            self.add_finding(
                "EC2-001", resource,
                issue=f"IMDSv2 is not enforced (HttpTokens: {tokens})",
                impact=(
                    "An SSRF bug in an application on this instance "
                    "could read the instance role's credentials "
                    "without a session token."
                ),
                evidence={
                    "InstanceId": instance_id,
                    "State": state,
                    "HttpTokens": tokens,
                    "HttpEndpoint": endpoint,
                    "HttpPutResponseHopLimit":
                        options.get("HttpPutResponseHopLimit"),
                    "IamInstanceProfile":
                        (instance.get("IamInstanceProfile") or {}).get("Arn"),
                }
            )


        # CHECK 2: Public IP address

        public_ip = instance.get("PublicIpAddress")

        if public_ip:

            self.add_finding(
                "EC2-002", resource,
                issue=f"Instance has a public IP address ({public_ip})",
                impact=(
                    "The instance is reachable from the internet on "
                    "every port its security groups allow."
                ),
                evidence={
                    "InstanceId": instance_id,
                    "State": state,
                    "PublicIpAddress": public_ip,
                    "PublicDnsName": instance.get("PublicDnsName") or None,
                    "SubnetId": instance.get("SubnetId"),
                    "VpcId": instance.get("VpcId"),
                    "SecurityGroups": [
                        g.get("GroupId")
                        for g in instance.get("SecurityGroups", [])
                    ],
                }
            )
