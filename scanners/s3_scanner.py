
import json

from aws_connection import get_boto3_client
from scanners.base import BaseScanner, collect
from botocore.exceptions import ClientError


class S3Scanner(BaseScanner):

    name = "S3"
    aws_service = "s3"

    def scan(self):

        s3 = get_boto3_client("s3")

        buckets = collect(s3, "list_buckets", "Buckets")

        for bucket in buckets:

            bucket_name = bucket["Name"]

            # CHECK 1: Public ACL

            try:

                acl = s3.get_bucket_acl(
                    Bucket=bucket_name
                )

                public_grants = []

                for grant in acl.get("Grants", []):

                    uri = grant.get(
                        "Grantee", {}
                    ).get("URI", "")

                    if (
                        "AllUsers" in uri
                        or "AuthenticatedUsers" in uri
                    ):

                        public_grants.append({
                            "Grantee": uri,
                            "Permission": grant.get("Permission"),
                        })

                if public_grants:

                    self.findings.append({

                        "id": "S3-001",
                        "severity": "CRITICAL",
                        "service": "S3",
                        "issue": "Bucket has public ACL",
                        "resource": bucket_name,
                        "impact": (
                            "Public grants may expose "
                            "bucket data."
                        ),
                        "remediation": (
                            "Remove public ACL grants "
                            "and restrict bucket access."
                        ),
                        "evidence": {"Grants": public_grants}
                    })

            except Exception as error:

                self.record_error(error)


            # CHECK 2: Public Bucket Policy

            try:

                response = s3.get_bucket_policy(
                    Bucket=bucket_name
                )

                policy = json.loads(
                    response["Policy"]
                )

                for statement in policy.get(
                    "Statement", []
                ):

                    principal = statement.get(
                        "Principal", ""
                    )

                    effect = statement.get(
                        "Effect", ""
                    )

                    if (
                        principal == "*"
                        and effect == "Allow"
                    ):

                        self.findings.append({

                            "id": "S3-002",
                            "severity": "CRITICAL",
                            "service": "S3",
                            "issue": (
                                "Bucket policy allows "
                                "public access"
                            ),
                            "resource": bucket_name,
                            "impact": (
                                "The policy may permit "
                                "unauthorized data access."
                            ),
                            "remediation": (
                                "Review and remove public "
                                "policy statements."
                            ),
                            "evidence": {
                                "Sid": statement.get("Sid"),
                                "Effect": effect,
                                "Principal": principal,
                                "Action": statement.get("Action"),
                                "Resource": statement.get("Resource"),
                            }
                        })

                        break

            except ClientError as error:

                code = error.response.get(
                    "Error", {}
                ).get("Code")

                if code != "NoSuchBucketPolicy":

                    self.record_error(error)

            except Exception as error:

                self.record_error(error)


            # CHECK 3: Versioning Disabled

            try:

                versioning = s3.get_bucket_versioning(
                    Bucket=bucket_name
                )

                status = versioning.get(
                    "Status", "Disabled"
                )

                if status != "Enabled":

                    self.findings.append({

                        "id": "S3-003",
                        "severity": "MEDIUM",
                        "service": "S3",
                        "issue": (
                            "Bucket versioning is disabled"
                        ),
                        "resource": bucket_name,
                        "impact": (
                            "Recovering overwritten or "
                            "deleted objects may be difficult."
                        ),
                        "remediation": (
                            "Enable S3 bucket versioning."
                        ),
                        "evidence": {
                            # AWS omits Status until versioning is first set.
                            "Status": versioning.get(
                                "Status", "not set (never enabled)"
                            )
                        }
                    })

                # CHECK 7: MFA delete (only meaningful when versioned)

                elif versioning.get("MFADelete") != "Enabled":

                    self.add_finding(
                        "S3-007", bucket_name,
                        impact=(
                            "Versions can be permanently deleted "
                            "without a second factor."
                        ),
                        evidence={
                            "Status": status,
                            "MFADelete": versioning.get(
                                "MFADelete", "not set"
                            ),
                        }
                    )

            except Exception as error:

                self.record_error(error)


            # CHECK 4: Default encryption

            try:

                s3.get_bucket_encryption(Bucket=bucket_name)

            except ClientError as error:

                if _code(error) == (
                    "ServerSideEncryptionConfigurationNotFoundError"
                ):

                    self.add_finding(
                        "S3-004", bucket_name,
                        impact=(
                            "New objects are not encrypted "
                            "at rest by default."
                        ),
                        evidence={
                            "ServerSideEncryptionConfiguration": None,
                            "GetBucketEncryption": _code(error),
                        }
                    )

                else:

                    self.record_error(error)

            except Exception as error:

                self.record_error(error)


            # CHECK 5: Block Public Access

            block_evidence = {}

            try:

                block = s3.get_public_access_block(
                    Bucket=bucket_name
                ).get("PublicAccessBlockConfiguration", {})

                disabled = [
                    key for key in BLOCK_PUBLIC_ACCESS_KEYS
                    if not block.get(key, False)
                ]

                block_evidence = {
                    key: bool(block.get(key, False))
                    for key in BLOCK_PUBLIC_ACCESS_KEYS
                }

            except ClientError as error:

                if _code(error) == (
                    "NoSuchPublicAccessBlockConfiguration"
                ):

                    disabled = list(BLOCK_PUBLIC_ACCESS_KEYS)

                    block_evidence = {
                        "PublicAccessBlockConfiguration": None,
                        "GetPublicAccessBlock": _code(error),
                    }

                else:

                    disabled = []
                    self.record_error(error)

            except Exception as error:

                disabled = []
                self.record_error(error)

            if disabled:

                self.add_finding(
                    "S3-005", bucket_name,
                    issue=(
                        "Block Public Access not fully enabled "
                        f"(off: {', '.join(disabled)})"
                    ),
                    impact=(
                        "A future ACL or policy change could "
                        "make the bucket public."
                    ),
                    evidence=block_evidence
                )


            # CHECK 6: Server access logging

            try:

                logging = s3.get_bucket_logging(
                    Bucket=bucket_name
                )

                if "LoggingEnabled" not in logging:

                    self.add_finding(
                        "S3-006", bucket_name,
                        impact=(
                            "Requests to the bucket cannot be "
                            "audited after an incident."
                        ),
                        evidence={"LoggingEnabled": None}
                    )

            except Exception as error:

                self.record_error(error)


BLOCK_PUBLIC_ACCESS_KEYS = (
    "BlockPublicAcls",
    "IgnorePublicAcls",
    "BlockPublicPolicy",
    "RestrictPublicBuckets",
)


def _code(error):

    return error.response.get("Error", {}).get("Code", "")


# Compatibility with existing app.py

def scan_s3():

    return S3Scanner().run()["findings"]
