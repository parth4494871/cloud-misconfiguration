
from aws_connection import get_boto3_client
from scanners.base import BaseScanner, collect


class VPCScanner(BaseScanner):

    name = "VPC"
    aws_service = "ec2"

    def scan(self):

        ec2 = get_boto3_client("ec2")

        vpcs = collect(ec2, "describe_vpcs", "Vpcs")

        try:

            logged = {
                log.get("ResourceId")
                for log in collect(ec2, "describe_flow_logs", "FlowLogs")
                if log.get("FlowLogStatus", "ACTIVE") == "ACTIVE"
            }

        except Exception as error:

            self.record_error(error)
            logged = None

        for vpc in vpcs:

            vpc_id = vpc["VpcId"]


            # CHECK 1: Default VPC in use

            if vpc.get("IsDefault", False):

                try:

                    interfaces = ec2.describe_network_interfaces(
                        Filters=[{"Name": "vpc-id", "Values": [vpc_id]}]
                    ).get("NetworkInterfaces", [])

                    if interfaces:

                        self.add_finding(
                            "VPC-001", vpc_id,
                            issue=(
                                "Default VPC is in use "
                                f"({len(interfaces)} network interfaces)"
                            ),
                            impact=(
                                "Default subnets assign public IPs and "
                                "were not designed for this workload."
                            ),
                            evidence={
                                "IsDefault": True,
                                "CidrBlock": vpc.get("CidrBlock"),
                                "network_interfaces": len(interfaces),
                            }
                        )

                except Exception as error:

                    self.record_error(error)


            # CHECK 2: Flow logs disabled

            if logged is not None and vpc_id not in logged:

                self.add_finding(
                    "VPC-002", vpc_id,
                    impact=(
                        "Network traffic cannot be investigated "
                        "after an incident."
                    ),
                    evidence={"active_flow_logs": 0}
                )
