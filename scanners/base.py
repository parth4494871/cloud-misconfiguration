
from dataclasses import dataclass, asdict
from datetime import datetime, timezone
from abc import ABC, abstractmethod
from urllib.request import urlopen
import json
import hashlib

from botocore.exceptions import ClientError
from aws_connection import get_aws_config
from scanners.rules import get_rule, cis_for


# Common finding structure

@dataclass(frozen=True)
class Finding:

    id: str
    severity: str
    service: str
    issue: str
    resource: str
    impact: str
    remediation: str
    region: str
    detected_at: str
    # Phase 2 (additive): CIS AWS Foundations v1.5.0 control ID(s), "" if none.
    cis_control: str = ""
    # Unique finding tracking identifier
    finding_uid: str = ""


# Exception for unavailable services

class ScannerSkipped(Exception):
    pass


# Parent class for all scanners

class BaseScanner(ABC):

    name = "Unknown"
    aws_service = ""

    def __init__(self):

        self.config = get_aws_config()
        self.region = self.config["region"]

        self.findings = []
        self.errors = []


    @abstractmethod
    def scan(self):
        pass


    def add_finding(self, rule_id, resource, issue=None,
                    impact="", remediation=None):
        """Phase 2 helper: append a finding using catalogue defaults."""
        rule = get_rule(rule_id)
        self.findings.append({
            "id": rule_id,
            "severity": rule["severity"],
            "service": rule["service"],
            "issue": issue or rule["title"],
            "resource": resource,
            "impact": impact,
            "remediation": remediation or rule["remediation"],
        })


    def record_error(self, error):

        if isinstance(error, ClientError):

            code = error.response.get(
                "Error", {}
            ).get("Code", "Unknown")

            self.errors.append(code)

        else:

            self.errors.append(
                type(error).__name__
            )


    def check_availability(self):

        if self.config["mode"] != "localstack":
            return

        if self.aws_service not in (
            "rds", "cloudtrail"
        ):
            return

        url = (
            self.config["endpoint_url"]
            + "/_localstack/health"
        )

        with urlopen(url, timeout=5) as response:

            health = json.load(response)

        services = health.get("services")

        if (
            isinstance(services, dict)
            and self.aws_service not in services
        ):

            raise ScannerSkipped(
                "Service unavailable in this LocalStack version."
            )


    def run(self):

        self.findings = []
        self.errors = []

        status = "ok"
        message = "Scan completed."

        output = []

        try:

            self.check_availability()

            self.scan()

        except ScannerSkipped as error:

            status = "skipped"
            message = str(error)

        except Exception as error:

            self.record_error(error)


        for item in self.findings:

            try:
                rule_id = item["id"]
                resource = item["resource"]
                reg = item.get("region", self.region)
                uid_hash = hashlib.sha256(f"{rule_id}:{resource}:{reg}".encode()).hexdigest()[:8].upper()
                finding_uid = f"FIND-{rule_id}-{uid_hash}"

                finding = Finding(

                    id=rule_id,

                    severity=item["severity"].upper(),

                    service=item["service"],

                    issue=item["issue"],

                    resource=resource,

                    impact=item["impact"],

                    remediation=item["remediation"],

                    region=reg,

                    detected_at=datetime.now(
                        timezone.utc
                    ).isoformat(),

                    cis_control=item.get(
                        "cis_control", cis_for(rule_id)
                    ),

                    finding_uid=finding_uid
                )

                output.append(asdict(finding))

            except (KeyError, TypeError, ValueError):

                self.errors.append(
                    "InvalidFindingSchema"
                )


        if self.errors:

            status = "error"

            message = "One or more checks failed."


        return {

            "scanner": self.name,

            "status": status,

            "message": message,

            "errors": self.errors,

            "findings": output

        }
