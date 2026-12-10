
from aws_connection import get_boto3_client
from scanners.base import BaseScanner


# port: (service name, severity). Rule ID is SG-PORT-<port>.

DANGEROUS_PORTS = {

    21: ("FTP", "HIGH"),

    22: ("SSH", "CRITICAL"),

    23: ("Telnet", "CRITICAL"),

    445: ("SMB", "CRITICAL"),

    1433: ("MSSQL", "HIGH"),

    3306: ("MySQL", "HIGH"),

    3389: ("RDP", "CRITICAL"),

    5432: ("PostgreSQL", "HIGH"),

    6379: ("Redis", "HIGH"),

    9200: ("Elasticsearch", "HIGH"),

    27017: ("MongoDB", "HIGH"),
}

# Internet-wide sources: IPv4 and IPv6.

OPEN_SOURCES = ("0.0.0.0/0", "::/0")

# A rule open to the internet spanning more ports than this is "wide".

WIDE_PORT_RANGE = 100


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

                self.check_rule(rule, resource)

        self.check_unused(ec2, groups)


    def check_rule(self, rule, resource):

        from_port = rule.get("FromPort", 0)

        to_port = rule.get("ToPort", 0)

        protocol = rule.get("IpProtocol", "")

        sources = [
            r.get("CidrIp", "") for r in rule.get("IpRanges", [])
        ] + [
            r.get("CidrIpv6", "") for r in rule.get("Ipv6Ranges", [])
        ]

        for cidr in sources:

            if cidr not in OPEN_SOURCES:

                continue


            # CHECK 1: All Traffic Open

            if protocol == "-1":

                self.findings.append({

                    "id": "SG-001",
                    "severity": "CRITICAL",
                    "service": "Security Groups",
                    "issue": (
                        f"All traffic open to {cidr}"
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


            # CHECK 3: Wide port range

            if to_port - from_port + 1 > WIDE_PORT_RANGE:

                self.add_finding(
                    "SG-003", resource,
                    issue=(
                        f"Ports {from_port}-{to_port} "
                        f"({protocol}) open to {cidr}"
                    ),
                    impact=(
                        "Any service started on these ports "
                        "is immediately internet-facing."
                    )
                )


            # CHECK 2: Dangerous Ports

            for port, (service, severity) in (
                DANGEROUS_PORTS.items()
            ):

                if from_port <= port <= to_port:

                    self.findings.append({

                        "id": f"SG-PORT-{port}",
                        "severity": severity,
                        "service": "Security Groups",
                        "issue": (
                            f"Port {port} ({service}) "
                            f"open to {cidr}"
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


    # CHECK 4: Unused groups (not attached to any network interface)

    def check_unused(self, ec2, groups):

        try:

            in_use = set()

            paginator = ec2.get_paginator(
                "describe_network_interfaces"
            )

            for page in paginator.paginate():

                for eni in page.get("NetworkInterfaces", []):

                    for attached in eni.get("Groups", []):

                        in_use.add(attached.get("GroupId"))

        except Exception as error:

            self.record_error(error)
            return

        for group in groups:

            # Default groups cannot be deleted; skip them.

            if group.get("GroupName") == "default":

                continue

            if group.get("GroupId") not in in_use:

                self.add_finding(
                    "SG-002",
                    f"{group.get('GroupName')} ({group.get('GroupId')})",
                    impact=(
                        "Stale groups clutter reviews and can be "
                        "attached later with outdated rules."
                    )
                )


# Compatibility with existing app.py

def scan_security_groups():

    return SecurityGroupScanner().run()["findings"]
