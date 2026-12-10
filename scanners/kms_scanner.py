
from aws_connection import get_boto3_client
from scanners.base import BaseScanner


class KMSScanner(BaseScanner):

    name = "KMS"
    aws_service = "kms"

    def scan(self):

        kms = get_boto3_client("kms")

        aliases = {}

        try:

            for page in kms.get_paginator("list_aliases").paginate():

                for alias in page.get("Aliases", []):

                    if alias.get("TargetKeyId"):

                        aliases.setdefault(
                            alias["TargetKeyId"], alias["AliasName"]
                        )

        except Exception as error:

            self.record_error(error)


        for page in kms.get_paginator("list_keys").paginate():

            for key in page.get("Keys", []):

                try:

                    self.check_key(kms, key["KeyId"], aliases)

                except Exception as error:

                    self.record_error(error)


    # CHECK 1: Rotation disabled on customer managed symmetric keys

    def check_key(self, kms, key_id, aliases):

        meta = kms.describe_key(KeyId=key_id)["KeyMetadata"]

        # Rotation only applies to enabled, customer managed,
        # symmetric encryption keys with AWS key material.

        if (
            meta.get("KeyManager") != "CUSTOMER"
            or meta.get("KeyState") != "Enabled"
            or meta.get("KeySpec", "SYMMETRIC_DEFAULT") != "SYMMETRIC_DEFAULT"
            or meta.get("Origin", "AWS_KMS") != "AWS_KMS"
        ):

            return

        status = kms.get_key_rotation_status(KeyId=key_id)

        if not status.get("KeyRotationEnabled", False):

            alias = aliases.get(key_id)

            self.add_finding(
                "KMS-001",
                f"{alias} ({key_id})" if alias else key_id,
                impact=(
                    "A compromised key version stays valid "
                    "for all data encrypted with it."
                ),
                evidence={
                    "KeyId": key_id,
                    "KeyRotationEnabled": False,
                    "KeyManager": meta.get("KeyManager"),
                    "KeySpec": meta.get("KeySpec", "SYMMETRIC_DEFAULT"),
                    "KeyState": meta.get("KeyState"),
                }
            )
