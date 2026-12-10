
from aws_connection import get_boto3_client
from scanners.base import BaseScanner


class EBSScanner(BaseScanner):

    name = "EBS"
    aws_service = "ec2"

    def scan(self):

        ec2 = get_boto3_client("ec2")


        # CHECK 4: Account-level encryption by default

        try:

            enabled = ec2.get_ebs_encryption_by_default().get(
                "EbsEncryptionByDefault", False
            )

            if not enabled:

                self.add_finding(
                    "EBS-004", f"Region {self.region}",
                    impact=(
                        "New volumes are created unencrypted "
                        "unless each launch opts in."
                    ),
                    evidence={
                        "EbsEncryptionByDefault": False,
                        "Region": self.region,
                    }
                )

        except Exception as error:

            self.record_error(error)


        # CHECK 1: Unencrypted volumes

        try:

            for page in ec2.get_paginator("describe_volumes").paginate():

                for volume in page.get("Volumes", []):

                    if not volume.get("Encrypted", False):

                        self.add_finding(
                            "EBS-001", _label(volume, "VolumeId"),
                            impact=(
                                "Data at rest and its snapshots "
                                "are not encrypted."
                            ),
                            evidence={
                                "VolumeId": volume.get("VolumeId"),
                                "Encrypted": False,
                                "Size": volume.get("Size"),
                                "State": volume.get("State"),
                                "AttachedInstances": [
                                    a.get("InstanceId")
                                    for a in volume.get("Attachments", [])
                                ],
                            }
                        )

        except Exception as error:

            self.record_error(error)


        # CHECK 2 / 3: Snapshots owned by this account

        try:

            paginator = ec2.get_paginator("describe_snapshots")
            pages = paginator.paginate(OwnerIds=["self"])
            localstack_owner = _localstack_owner_id() if self.config["mode"] == "localstack" else None

            for page in pages:

                for snapshot in page.get("Snapshots", []):

                    # LocalStack 3.8 may ignore OwnerIds=["self"] and return
                    # snapshots from its synthetic AMI catalogue. Filter those
                    # results using the account identity returned by STS. AWS
                    # already enforces the owner filter server-side.
                    if localstack_owner is not None and snapshot.get("OwnerId") != localstack_owner:
                        continue

                    self.check_snapshot(ec2, snapshot)

        except Exception as error:

            self.record_error(error)


    def check_snapshot(self, ec2, snapshot):

        snapshot_id = snapshot["SnapshotId"]
        resource = _label(snapshot, "SnapshotId")

        if not snapshot.get("Encrypted", False):

            self.add_finding(
                "EBS-003", resource,
                impact=(
                    "Volumes restored from this snapshot "
                    "start unencrypted."
                ),
                evidence={
                    "SnapshotId": snapshot_id,
                    "Encrypted": False,
                    "VolumeId": snapshot.get("VolumeId"),
                }
            )

        try:

            permissions = ec2.describe_snapshot_attribute(
                SnapshotId=snapshot_id,
                Attribute="createVolumePermission"
            ).get("CreateVolumePermissions", [])

            if any(p.get("Group") == "all" for p in permissions):

                self.add_finding(
                    "EBS-002", resource,
                    impact=(
                        "Any AWS account can copy this snapshot "
                        "and read the disk contents."
                    ),
                    evidence={
                        "SnapshotId": snapshot_id,
                        "Attribute": "createVolumePermission",
                        "CreateVolumePermissions": permissions,
                    }
                )

        except Exception as error:

            self.record_error(error)


def _label(item, id_key):

    name = next(
        (t["Value"] for t in item.get("Tags", []) if t.get("Key") == "Name"),
        None
    )

    return f"{name} ({item[id_key]})" if name else item[id_key]


def _localstack_owner_id():
    """Return LocalStack's active account id for client-side owner filtering."""
    sts = get_boto3_client("sts")
    return str(sts.get_caller_identity()["Account"])
