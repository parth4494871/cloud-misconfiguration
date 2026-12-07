
from aws_connection import get_boto3_client
from scanners.base import BaseScanner


DANGEROUS_PORTS = {

    22: ("SSH", "CRITICAL"),

    3389: ("RDP", "CRITICAL"),

    3306: ("MySQL", "HIGH"),

    5432: ("PostgreSQL", "HIGH"),

    0: ("All Traffic", "CRITICAL")
}


class SecurityGroupScanner(BaseScanner):

    name = "Security Groups"
    aws_service = "ec2"

    def scan(self):

        ec2 = get_boto3_client("ec2")

        groups = ec2.describe_security_groups().get(
            "SecurityGroups", []
        )

        for group in groups:

            group_id = group.get(
                "GroupId", "Unknown"
            )

            group_name = group.get(
                "GroupName", "Unknown"
            )

            resource = f"{group_name} ({group_id})"

            for rule in group.get(
                "IpPermissions", []
            ):

                from_port = rule.get(
                    "FromPort", 0
                )

                to_port = rule.get(
                    "ToPort", 0
                )

                protocol = rule.get(
                    "IpProtocol", ""
                )

                for ip_range in rule.get(
                    "IpRanges", []
                ):

                    cidr = ip_range.get(
                        "CidrIp", ""
                    )

                    if cidr != "0.0.0.0/0":

                        continue


                    # CHECK 1: All Traffic Open

                    if protocol == "-1":

                        self.findings.append({

                            "id": "SG-001",
                            "severity": "CRITICAL",
                            "service": "Security Groups",
                            "issue": (
                                "All traffic open to 0.0.0.0/0"
                            ),
                            "resource": resource,
                            "impact": (
                                "The rule permits unrestricted "
                                "inbound network access."
                            ),
                            "remediation": (
                                "Restrict incoming traffic "
                                "to required ports and sources."
                            )
                        })

                        continue


                    # CHECK 2: Dangerous Ports

                    for port, details in (
                        DANGEROUS_PORTS.items()
                    ):

                        if port == 0:

                            continue

                        service, severity = details

                        if from_port <= port <= to_port:

                            self.findings.append({

                                "id": f"SG-PORT-{port}",
                                "severity": severity,
                                "service": "Security Groups",
                                "issue": (
                                    f"Port {port} ({service}) "
                                    "open to 0.0.0.0/0"
                                ),
                                "resource": resource,
                                "impact": (
                                    f"{service} may be exposed "
                                    "to unauthorized network access."
                                ),
                                "remediation": (
                                    f"Restrict access to port "
                                    f"{port} to trusted IP ranges."
                                )
                            })


# Compatibility with existing app.py

def scan_security_groups():

    return SecurityGroupScanner().run()["findings"]
