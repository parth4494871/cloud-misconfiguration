
from scanners.s3_scanner import S3Scanner
from scanners.iam_scanner import IAMScanner
from scanners.sg_scanner import SecurityGroupScanner
from scanners.rds_scanner import RDSScanner
from scanners.cloudtrail_scanner import CloudTrailScanner


scanners = [
    S3Scanner(),
    IAMScanner(),
    SecurityGroupScanner(),
    RDSScanner(),
    CloudTrailScanner()
]

required_fields = {
    "id",
    "severity",
    "service",
    "issue",
    "resource",
    "impact",
    "remediation",
    "region",
    "detected_at"
}

total_findings = 0

print("\n===== SCANNER TEST STARTED =====\n")

for scanner in scanners:

    result = scanner.run()

    print("Scanner:", result["scanner"])

    print("Status:", result["status"].upper())

    print("Findings:", len(result["findings"]))

    print("Message:", result["message"])

    print("Errors:", result["errors"])

    assert result["status"] in {
        "ok", "skipped", "error"
    }

    for finding in result["findings"]:

        assert required_fields.issubset(
            finding.keys()
        ), "Invalid finding schema"

        print(
            " -",
            finding["id"],
            finding["issue"]
        )

    total_findings += len(result["findings"])

    print("-" * 40)

print("Total findings:", total_findings)

print("Finding schema validation passed.")

print("===== SCANNER TEST FINISHED =====")

