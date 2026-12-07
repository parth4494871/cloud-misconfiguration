
from datetime import datetime, timezone

from aws_connection import get_boto3_client
from scanners.base import BaseScanner


class IAMScanner(BaseScanner):

    name = "IAM"
    aws_service = "iam"

    def scan(self):

        iam = get_boto3_client("iam")

        users = iam.list_users().get(
            "Users", []
        )

        for user in users:

            username = user["UserName"]


            # CHECK 1: Missing MFA

            try:

                devices = iam.list_mfa_devices(
                    UserName=username
                )

                if not devices.get("MFADevices", []):

                    self.findings.append({

                        "id": "IAM-001",
                        "severity": "HIGH",
                        "service": "IAM",
                        "issue": "User has no MFA enabled",
                        "resource": username,
                        "impact": (
                            "Account access is less secure "
                            "without a second authentication factor."
                        ),
                        "remediation": (
                            "Enable multi-factor authentication "
                            "for this IAM user."
                        )
                    })

            except Exception as error:

                self.record_error(error)


            # CHECK 2: Old Access Keys

            try:

                keys = iam.list_access_keys(
                    UserName=username
                )

                for key in keys.get(
                    "AccessKeyMetadata", []
                ):

                    created = key.get("CreateDate")

                    if created:

                        if created.tzinfo is None:

                            created = created.replace(
                                tzinfo=timezone.utc
                            )

                        age_days = (
                            datetime.now(timezone.utc)
                            - created
                        ).days

                        if age_days > 90:

                            self.findings.append({

                                "id": "IAM-002",
                                "severity": "MEDIUM",
                                "service": "IAM",
                                "issue": (
                                    f"Access key is "
                                    f"{age_days} days old"
                                ),
                                "resource": (
                                    f"{username} "
                                    f"(Key: {key['AccessKeyId']})"
                                ),
                                "impact": (
                                    "Long-lived access keys "
                                    "increase exposure risk."
                                ),
                                "remediation": (
                                    "Rotate the access key "
                                    "and retire the old key."
                                )
                            })

            except Exception as error:

                self.record_error(error)


            # CHECK 3: Administrator Access

            try:

                policies = (
                    iam.list_attached_user_policies(
                        UserName=username
                    )
                )

                for policy in policies.get(
                    "AttachedPolicies", []
                ):

                    if (
                        policy["PolicyName"]
                        == "AdministratorAccess"
                    ):

                        self.findings.append({

                            "id": "IAM-003",
                            "severity": "CRITICAL",
                            "service": "IAM",
                            "issue": (
                                "User has AdministratorAccess "
                                "policy"
                            ),
                            "resource": username,
                            "impact": (
                                "The user has broad "
                                "administrative permissions."
                            ),
                            "remediation": (
                                "Replace administrator access "
                                "with least-privilege permissions "
                                "where appropriate."
                            )
                        })

            except Exception as error:

                self.record_error(error)


# Compatibility with existing app.py

def scan_iam():

    return IAMScanner().run()["findings"]
