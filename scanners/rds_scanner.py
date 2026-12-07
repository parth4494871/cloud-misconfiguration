
from aws_connection import get_boto3_client
from scanners.base import BaseScanner


class RDSScanner(BaseScanner):

    name = "RDS"
    aws_service = "rds"

    def scan(self):

        rds = get_boto3_client("rds")

        instances = rds.describe_db_instances().get(
            "DBInstances", []
        )

        for database in instances:

            db_id = database.get(
                "DBInstanceIdentifier", "Unknown"
            )


            # CHECK 1: Public Database

            if database.get(
                "PubliclyAccessible", False
            ):

                self.findings.append({

                    "id": "RDS-001",
                    "severity": "CRITICAL",
                    "service": "RDS",
                    "issue": (
                        "Database is publicly accessible"
                    ),
                    "resource": db_id,
                    "impact": (
                        "The database may be reachable "
                        "from the public internet."
                    ),
                    "remediation": (
                        "Disable public accessibility "
                        "and use private network access."
                    )
                })


            # CHECK 2: Missing Encryption

            if not database.get(
                "StorageEncrypted", False
            ):

                self.findings.append({

                    "id": "RDS-002",
                    "severity": "HIGH",
                    "service": "RDS",
                    "issue": (
                        "Database storage is not encrypted"
                    ),
                    "resource": db_id,
                    "impact": (
                        "Stored database information "
                        "is not protected by storage encryption."
                    ),
                    "remediation": (
                        "Create an encrypted snapshot copy "
                        "and restore to an encrypted instance "
                        "using a planned migration."
                    )
                })


            # CHECK 3: Disabled Backups

            retention = database.get(
                "BackupRetentionPeriod", 0
            )

            if retention == 0:

                self.findings.append({

                    "id": "RDS-003",
                    "severity": "HIGH",
                    "service": "RDS",
                    "issue": (
                        "Automated backups are disabled"
                    ),
                    "resource": db_id,
                    "impact": (
                        "Database recovery may not be "
                        "possible after data loss."
                    ),
                    "remediation": (
                        "Enable automated backups with "
                        "an appropriate retention period."
                    )
                })


# Compatibility with existing app.py

def scan_rds():

    return RDSScanner().run()["findings"]
