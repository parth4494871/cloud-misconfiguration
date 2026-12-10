"""
Rule catalogue: the single source of truth for every rule ID.

Each entry: severity, service, title, CIS AWS Foundations Benchmark v1.5.0
control ID ("" when no direct control exists) and remediation summary.
Scanners still emit full finding dicts (see INTERFACES.md); BaseScanner
fills `cis_control` from this table. RULES.md is generated from it:

    python -m scanners.rules > RULES.md
"""

CIS_BENCHMARK = "CIS AWS Foundations Benchmark v1.5.0"

RULES = {
    # ---------------------------------------------------------------- S3
    "S3-001": ("CRITICAL", "S3", "Bucket has public ACL", "2.1.5",
               "Remove AllUsers/AuthenticatedUsers grants and enable Block Public Access."),
    "S3-002": ("CRITICAL", "S3", "Bucket policy allows public access", "2.1.5",
               "Remove statements with Principal '*' or scope them with conditions."),
    "S3-003": ("MEDIUM", "S3", "Bucket versioning is disabled", "",
               "Enable bucket versioning."),
    "S3-004": ("MEDIUM", "S3", "Default encryption is not configured", "2.1.1",
               "Configure default SSE-S3 or SSE-KMS encryption on the bucket."),
    "S3-005": ("HIGH", "S3", "Block Public Access is not fully enabled", "2.1.5",
               "Enable all four Block Public Access settings on the bucket."),
    "S3-006": ("LOW", "S3", "Server access logging is disabled", "3.6",
               "Enable server access logging to a dedicated log bucket."),
    "S3-007": ("LOW", "S3", "MFA delete is not enabled on a versioned bucket", "2.1.3",
               "Enable MFA delete using the root account credentials."),
    # --------------------------------------------------------------- IAM
    "IAM-001": ("HIGH", "IAM", "User has no MFA enabled", "1.10",
                "Enable MFA for every user with console access."),
    "IAM-002": ("MEDIUM", "IAM", "Access key older than 90 days", "1.14",
                "Rotate the access key and deactivate the old one."),
    "IAM-003": ("CRITICAL", "IAM", "User has AdministratorAccess policy", "1.16",
                "Replace administrator access with least-privilege policies."),
    "IAM-004": ("HIGH", "IAM", "No account password policy", "1.8",
                "Create a password policy (min length 14, reuse prevention 24)."),
    "IAM-005": ("MEDIUM", "IAM", "Password policy is weak", "1.8, 1.9",
                "Require min length 14 and prevent reuse of the last 24 passwords."),
    "IAM-006": ("CRITICAL", "IAM", "Root account has access keys", "1.4",
                "Delete all root account access keys."),
    "IAM-007": ("CRITICAL", "IAM", "Root account has no MFA", "1.5",
                "Enable MFA (preferably hardware) on the root account."),
    "IAM-008": ("MEDIUM", "IAM", "Credentials unused for 45+ days", "1.12",
                "Disable or remove passwords and access keys unused for 45 days."),
    "IAM-009": ("CRITICAL", "IAM", "Inline policy grants full '*:*' access", "1.16",
                "Remove the wildcard statement and grant only required actions."),
    # --------------------------------------------------- Security Groups
    "SG-001": ("CRITICAL", "Security Groups", "All traffic open to the internet", "5.2, 5.3",
               "Restrict inbound rules to required ports and trusted sources."),
    "SG-002": ("LOW", "Security Groups", "Security group is unused", "",
               "Delete security groups not attached to any network interface."),
    "SG-003": ("HIGH", "Security Groups", "Wide port range open to the internet", "5.2, 5.3",
               "Replace the range with the specific ports the workload needs."),
    "SG-PORT-21": ("HIGH", "Security Groups", "FTP (21) open to the internet", "5.2, 5.3",
                   "Restrict port 21 to trusted ranges or use SFTP."),
    "SG-PORT-22": ("CRITICAL", "Security Groups", "SSH (22) open to the internet", "5.2, 5.3",
                   "Restrict port 22 to trusted ranges or use SSM Session Manager."),
    "SG-PORT-23": ("CRITICAL", "Security Groups", "Telnet (23) open to the internet", "5.2, 5.3",
                   "Close port 23; Telnet sends credentials in clear text."),
    "SG-PORT-445": ("CRITICAL", "Security Groups", "SMB (445) open to the internet", "5.2, 5.3",
                    "Close port 445 to the internet."),
    "SG-PORT-1433": ("HIGH", "Security Groups", "MSSQL (1433) open to the internet", "5.2, 5.3",
                     "Restrict database ports to application subnets."),
    "SG-PORT-3306": ("HIGH", "Security Groups", "MySQL (3306) open to the internet", "5.2, 5.3",
                     "Restrict database ports to application subnets."),
    "SG-PORT-3389": ("CRITICAL", "Security Groups", "RDP (3389) open to the internet", "5.2, 5.3",
                     "Restrict port 3389 to trusted ranges or use a bastion."),
    "SG-PORT-5432": ("HIGH", "Security Groups", "PostgreSQL (5432) open to the internet", "5.2, 5.3",
                     "Restrict database ports to application subnets."),
    "SG-PORT-6379": ("HIGH", "Security Groups", "Redis (6379) open to the internet", "5.2, 5.3",
                     "Restrict Redis to application subnets and enable AUTH."),
    "SG-PORT-9200": ("HIGH", "Security Groups", "Elasticsearch (9200) open to the internet", "5.2, 5.3",
                     "Restrict Elasticsearch to private subnets."),
    "SG-PORT-27017": ("HIGH", "Security Groups", "MongoDB (27017) open to the internet", "5.2, 5.3",
                      "Restrict MongoDB to private subnets and enable auth."),
    # --------------------------------------------------------------- RDS
    "RDS-001": ("CRITICAL", "RDS", "Database is publicly accessible", "2.3.3",
                "Disable public accessibility and use private subnets."),
    "RDS-002": ("HIGH", "RDS", "Database storage is not encrypted", "2.3.1",
                "Restore from an encrypted snapshot copy to an encrypted instance."),
    "RDS-003": ("HIGH", "RDS", "Automated backups are disabled", "",
                "Set a backup retention period of at least 7 days."),
    "RDS-004": ("MEDIUM", "RDS", "Multi-AZ is disabled", "",
                "Enable Multi-AZ deployment for production databases."),
    "RDS-005": ("LOW", "RDS", "Auto minor version upgrade is disabled", "2.3.2",
                "Enable auto minor version upgrade."),
    "RDS-006": ("MEDIUM", "RDS", "Deletion protection is disabled", "",
                "Enable deletion protection."),
    # -------------------------------------------------------- CloudTrail
    "CT-001": ("CRITICAL", "CloudTrail", "No CloudTrail trails configured", "3.1",
               "Create a multi-region trail."),
    "CT-002": ("CRITICAL", "CloudTrail", "CloudTrail logging is disabled", "3.1",
               "Start logging on the trail."),
    "CT-003": ("MEDIUM", "CloudTrail", "Log file validation is disabled", "3.2",
               "Enable log file integrity validation."),
    "CT-004": ("MEDIUM", "CloudTrail", "Trail is not multi-region", "3.1",
               "Enable multi-region logging on the trail."),
    "CT-005": ("MEDIUM", "CloudTrail", "Trail logs are not encrypted with KMS", "3.7",
               "Configure SSE-KMS with a customer managed key for the trail."),
    "CT-006": ("MEDIUM", "CloudTrail", "Trail is not integrated with CloudWatch Logs", "3.4",
               "Send trail events to a CloudWatch Logs log group."),
    # --------------------------------------------------------------- EBS
    "EBS-001": ("HIGH", "EBS", "EBS volume is not encrypted", "2.2.1",
                "Migrate data to an encrypted volume via an encrypted snapshot copy."),
    "EBS-002": ("CRITICAL", "EBS", "EBS snapshot is public", "",
                "Remove the 'all' createVolumePermission from the snapshot."),
    "EBS-003": ("MEDIUM", "EBS", "EBS snapshot is not encrypted", "",
                "Copy the snapshot with encryption enabled and delete the original."),
    "EBS-004": ("MEDIUM", "EBS", "EBS encryption by default is disabled", "2.2.1",
                "Enable EBS encryption by default in every region."),
    # --------------------------------------------------------------- EC2
    "EC2-001": ("HIGH", "EC2", "IMDSv2 is not enforced (IMDSv1 allowed)", "",
                "Set the instance metadata option HttpTokens to required."),
    "EC2-002": ("MEDIUM", "EC2", "Instance has a public IP address", "",
                "Move the instance to a private subnet behind a load balancer or NAT, "
                "or confirm the exposure is intended."),
    # --------------------------------------------------------------- KMS
    "KMS-001": ("MEDIUM", "KMS", "Customer managed key rotation is disabled", "3.8",
                "Enable automatic annual key rotation."),
    # ------------------------------------------------------------ Lambda
    "LAMBDA-001": ("HIGH", "Lambda", "Function URL has no authentication", "",
                   "Set the function URL AuthType to AWS_IAM or remove the URL."),
    "LAMBDA-002": ("HIGH", "Lambda", "Resource policy allows public invocation", "",
                   "Remove Principal '*' statements or add source conditions."),
    "LAMBDA-003": ("MEDIUM", "Lambda", "Function uses a deprecated runtime", "",
                   "Upgrade the function to a supported runtime."),
    # --------------------------------------------------------------- VPC
    "VPC-001": ("LOW", "VPC", "Default VPC is in use", "",
                "Move workloads to a purpose-built VPC and delete the default VPC."),
    "VPC-002": ("MEDIUM", "VPC", "VPC flow logs are disabled", "3.9",
                "Enable flow logs (at least REJECT traffic) for the VPC."),
}


def get_rule(rule_id):
    """Return the catalogue entry as a dict, or None for unknown IDs."""
    entry = RULES.get(rule_id)
    if entry is None:
        return None
    severity, service, title, cis, remediation = entry
    return {"id": rule_id, "severity": severity, "service": service,
            "title": title, "cis_control": cis, "remediation": remediation}


def cis_for(rule_id):
    entry = RULES.get(rule_id)
    return entry[3] if entry else ""


def render_markdown():
    lines = [
        "# Rule Catalogue",
        "",
        f"Compliance references use the {CIS_BENCHMARK}. "
        "`-` means no direct CIS control maps to the rule.",
        "",
        "Generated from `scanners/rules.py` (`python -m scanners.rules > RULES.md`). "
        "Edit the catalogue, not this file.",
        "",
    ]
    service = None
    for rule_id, (sev, svc, title, cis, fix) in RULES.items():
        if svc != service:
            service = svc
            lines += ["", f"## {svc}", "",
                      "| Rule ID | Severity | Description | Remediation | CIS |",
                      "|---|---|---|---|---|"]
        lines.append(f"| `{rule_id}` | {sev} | {title} | {fix} | {cis or '-'} |")
    return "\n".join(lines) + "\n"


if __name__ == "__main__":
    print(render_markdown(), end="")
