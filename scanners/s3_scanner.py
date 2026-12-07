
import json

from aws_connection import get_boto3_client
from scanners.base import BaseScanner
from botocore.exceptions import ClientError


class S3Scanner(BaseScanner):

    name = "S3"
    aws_service = "s3"

    def scan(self):

        s3 = get_boto3_client("s3")

        buckets = s3.list_buckets().get(
            "Buckets", []
        )

        for bucket in buckets:

            bucket_name = bucket["Name"]

            # CHECK 1: Public ACL

            try:

                acl = s3.get_bucket_acl(
                    Bucket=bucket_name
                )

                for grant in acl.get("Grants", []):

                    uri = grant.get(
                        "Grantee", {}
                    ).get("URI", "")

                    if (
                        "AllUsers" in uri
                        or "AuthenticatedUsers" in uri
                    ):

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
                            )
                        })

                        break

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
                            )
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
                        )
                    })

            except Exception as error:

                self.record_error(error)


# Compatibility with existing app.py

def scan_s3():

    return S3Scanner().run()["findings"]
