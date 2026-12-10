from unittest.mock import patch

from scanners.rds_scanner import RDSScanner
from tests.conftest import run, ids_for

BASE = dict(DBInstanceClass="db.t3.micro", Engine="postgres", MasterUsername="admin",
            MasterUserPassword="password123", AllocatedStorage=20)


def test_failing_instance(aws, client):
    client("rds").create_db_instance(
        DBInstanceIdentifier="bad-db", PubliclyAccessible=True, StorageEncrypted=False,
        BackupRetentionPeriod=0, MultiAZ=False, AutoMinorVersionUpgrade=False,
        DeletionProtection=False, **BASE)
    _, findings = run(RDSScanner)
    # moto ignores AutoMinorVersionUpgrade=False, so RDS-005 is tested below.
    assert {"RDS-001", "RDS-002", "RDS-003", "RDS-004", "RDS-006"} \
        <= ids_for(findings, "bad-db")


def test_auto_minor_upgrade_disabled(aws):
    class FakeRDS:
        def describe_db_instances(self):
            return {"DBInstances": [{"DBInstanceIdentifier": "old-db", "StorageEncrypted": True,
                                     "BackupRetentionPeriod": 7, "MultiAZ": True,
                                     "DeletionProtection": True,
                                     "AutoMinorVersionUpgrade": False}]}
    with patch("scanners.rds_scanner.get_boto3_client", lambda service: FakeRDS()):
        _, findings = run(RDSScanner)
    assert [f["id"] for f in findings] == ["RDS-005"]


def test_passing_instance(aws, client):
    client("rds").create_db_instance(
        DBInstanceIdentifier="good-db", PubliclyAccessible=False, StorageEncrypted=True,
        BackupRetentionPeriod=7, MultiAZ=True, AutoMinorVersionUpgrade=True,
        DeletionProtection=True, **BASE)
    _, findings = run(RDSScanner)
    assert ids_for(findings, "good-db") == set()
