
from dataclasses import dataclass, asdict, field
from datetime import datetime, timezone
from abc import ABC, abstractmethod
from urllib.request import urlopen
import json

from botocore.exceptions import ClientError
from aws_connection import get_aws_config
from scanners.rules import get_rule, cis_for
from scanners.remediation import remediation_for
from scanners import identity


def collect(client, operation, key, **kwargs):
    """Return every item of a list/describe call, following pagination.

    A truncated first page would make a scan look complete while missing
    resources, which could wrongly resolve findings, so paginate whenever
    botocore supports it.
    """
    can_paginate = getattr(client, "can_paginate", None)
    if can_paginate is not None and can_paginate(operation):
        return [item
                for page in client.get_paginator(operation).paginate(**kwargs)
                for item in page.get(key, [])]
    return getattr(client, operation)(**kwargs).get(key, [])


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
    # Unique finding tracking identifier (display form of the fingerprint)
    finding_uid: str = ""
    # Stable identity: SHA-256 of account + scope region + rule + resource
    fingerprint: str = ""
    account_id: str = ""
    resource_id: str = ""
    # Structured guidance from scanners/remediation.py; None for unknown rules
    remediation_detail: dict = field(default=None)
    # The AWS configuration values that triggered the rule, e.g.
    # {"IpProtocol": "tcp", "Port": 22, "CidrIp": "0.0.0.0/0"}. Keys use the
    # AWS API field name where one exists. {} when a scanner recorded none.
    evidence: dict = field(default_factory=dict)


def clean_evidence(value):
    """Make evidence JSON-safe: datetimes to ISO strings, unknown types to str."""
    if isinstance(value, dict):
        return {str(k): clean_evidence(v) for k, v in value.items()}
    if isinstance(value, (list, tuple, set)):
        return [clean_evidence(v) for v in value]
    if isinstance(value, datetime):
        if value.tzinfo is None:
            value = value.replace(tzinfo=timezone.utc)
        return value.isoformat()
    if value is None or isinstance(value, (str, int, float, bool)):
        return value
    return str(value)


# Exception for unavailable services

class ScannerSkipped(Exception):
    pass


# Parent class for all scanners

class BaseScanner(ABC):

    name = "Unknown"
    aws_service = ""

    def __init__(self, account_id=None):

        self.account_id = account_id
        self.config = get_aws_config()
        self.region = self.config["region"]

        self.findings = []
        self.errors = []


    @abstractmethod
    def scan(self):
        pass


    def add_finding(self, rule_id, resource, issue=None,
                    impact="", remediation=None, evidence=None):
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
            "evidence": evidence or {},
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
                digest = identity.fingerprint(
                    self.account_id, item["service"], reg, rule_id,
                    item.get("resource_id") or resource
                )
                finding_uid = identity.finding_uid(rule_id, digest)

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

                    finding_uid=finding_uid,

                    fingerprint=digest,

                    account_id=self.account_id or "",

                    resource_id=identity.resource_id(
                        item.get("resource_id") or resource
                    ),

                    remediation_detail=remediation_for(rule_id),

                    evidence=clean_evidence(item.get("evidence") or {})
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
