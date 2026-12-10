
from aws_connection import get_boto3_client
from scanners.base import BaseScanner


class CloudTrailScanner(BaseScanner):

    name = "CloudTrail"
    aws_service = "cloudtrail"

    def scan(self):

        cloudtrail = get_boto3_client(
            "cloudtrail"
        )

        trails = cloudtrail.describe_trails().get(
            "trailList", []
        )


        # CHECK 1: No CloudTrail Configured

        if not trails:

            self.findings.append({

                "id": "CT-001",
                "severity": "CRITICAL",
                "service": "CloudTrail",
                "issue": (
                    "No CloudTrail trails configured"
                ),
                "resource": "Account-wide",
                "impact": (
                    "Continuous audit records may "
                    "not be available."
                ),
                "remediation": (
                    "Configure a CloudTrail trail "
                    "with an appropriate log destination."
                ),
                "evidence": {"trailList": []}
            })

            return


        for trail in trails:

            trail_name = trail.get(
                "Name", "Unknown"
            )


            # CHECK 2: Logging Disabled

            try:

                status = cloudtrail.get_trail_status(
                    Name=trail_name
                )

                if not status.get(
                    "IsLogging", False
                ):

                    self.findings.append({

                        "id": "CT-002",
                        "severity": "CRITICAL",
                        "service": "CloudTrail",
                        "issue": (
                            "CloudTrail logging is disabled"
                        ),
                        "resource": trail_name,
                        "impact": (
                            "The trail is not recording "
                            "its configured events."
                        ),
                        "remediation": (
                            "Start logging for this "
                            "CloudTrail trail."
                        ),
                        "evidence": {
                            "IsLogging": False,
                            "LatestDeliveryTime":
                                status.get("LatestDeliveryTime"),
                            "StopLoggingTime":
                                status.get("StopLoggingTime"),
                        }
                    })

            except Exception as error:

                self.record_error(error)


            # CHECK 3: Log Validation Disabled

            if not trail.get(
                "LogFileValidationEnabled", False
            ):

                self.findings.append({

                    "id": "CT-003",
                    "severity": "MEDIUM",
                    "service": "CloudTrail",
                    "issue": (
                        "Log file validation is disabled"
                    ),
                    "resource": trail_name,
                    "impact": (
                        "Detecting unauthorized log "
                        "modifications is more difficult."
                    ),
                    "remediation": (
                        "Enable CloudTrail log "
                        "file integrity validation."
                    ),
                    "evidence": {"LogFileValidationEnabled": False}
                })


            # CHECK 4: Multi-Region Disabled

            if not trail.get(
                "IsMultiRegionTrail", False
            ):

                self.findings.append({

                    "id": "CT-004",
                    "severity": "MEDIUM",
                    "service": "CloudTrail",
                    "issue": "Trail is not multi-region",
                    "resource": trail_name,
                    "impact": (
                        "Activity in other regions may "
                        "not be captured by this trail."
                    ),
                    "remediation": (
                        "Enable multi-region logging "
                        "where appropriate."
                    ),
                    "evidence": {
                        "IsMultiRegionTrail": False,
                        "HomeRegion": trail.get("HomeRegion"),
                    }
                })


            # CHECK 5: KMS encryption

            if not trail.get("KmsKeyId"):

                self.add_finding(
                    "CT-005", trail_name,
                    impact=(
                        "Log files rely only on default S3 "
                        "encryption, without key-level access control."
                    ),
                    evidence={
                        "KmsKeyId": None,
                        "S3BucketName": trail.get("S3BucketName"),
                    }
                )


            # CHECK 6: CloudWatch Logs integration

            if not trail.get("CloudWatchLogsLogGroupArn"):

                self.add_finding(
                    "CT-006", trail_name,
                    impact=(
                        "No real-time metric filters or alarms "
                        "can be built on account activity."
                    ),
                    evidence={"CloudWatchLogsLogGroupArn": None}
                )


# Compatibility with existing app.py

def scan_cloudtrail():

    return CloudTrailScanner().run()["findings"]
