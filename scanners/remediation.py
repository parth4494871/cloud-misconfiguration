"""
Structured remediation guidance, one entry per rule ID in scanners/rules.py.

Each entry has:
  summary     one-paragraph explanation of the recommended fix
  steps       ordered configuration changes (console wording, CLI where useful)
  verify      how to confirm the issue is resolved
  references  AWS documentation URLs; CIS controls come from rules.py

This module is guidance only. Nothing here is executed: the scanner is
detection-only and never changes AWS resources.
"""
from scanners.rules import RULES, CIS_BENCHMARK

_D = "https://docs.aws.amazon.com"

DOCS = {
    "s3_bpa": f"{_D}/AmazonS3/latest/userguide/access-control-block-public-access.html",
    "s3_acl": f"{_D}/AmazonS3/latest/userguide/acl-overview.html",
    "s3_policy": f"{_D}/AmazonS3/latest/userguide/bucket-policies.html",
    "s3_versioning": f"{_D}/AmazonS3/latest/userguide/Versioning.html",
    "s3_encryption": f"{_D}/AmazonS3/latest/userguide/default-bucket-encryption.html",
    "s3_logging": f"{_D}/AmazonS3/latest/userguide/ServerLogs.html",
    "s3_mfa_delete": f"{_D}/AmazonS3/latest/userguide/MultiFactorAuthenticationDelete.html",
    "iam_mfa": f"{_D}/IAM/latest/UserGuide/id_credentials_mfa.html",
    "iam_keys": f"{_D}/IAM/latest/UserGuide/id_credentials_access-keys.html",
    "iam_pw_policy": f"{_D}/IAM/latest/UserGuide/id_credentials_passwords_account-policy.html",
    "iam_root": f"{_D}/IAM/latest/UserGuide/id_root-user.html",
    "iam_best": f"{_D}/IAM/latest/UserGuide/best-practices.html",
    "iam_unused": f"{_D}/IAM/latest/UserGuide/id_credentials_finding-unused.html",
    "sg": f"{_D}/vpc/latest/userguide/vpc-security-groups.html",
    "sg_rules": f"{_D}/vpc/latest/userguide/security-group-rules.html",
    "ssm_session": f"{_D}/systems-manager/latest/userguide/session-manager.html",
    "rds_vpc": f"{_D}/AmazonRDS/latest/UserGuide/USER_VPC.WorkingWithRDSInstanceinaVPC.html",
    "rds_encryption": f"{_D}/AmazonRDS/latest/UserGuide/Overview.Encryption.html",
    "rds_backups": f"{_D}/AmazonRDS/latest/UserGuide/USER_WorkingWithAutomatedBackups.html",
    "rds_multiaz": f"{_D}/AmazonRDS/latest/UserGuide/Concepts.MultiAZ.html",
    "rds_upgrade": f"{_D}/AmazonRDS/latest/UserGuide/USER_UpgradeDBInstance.Upgrading.html",
    "rds_delete": f"{_D}/AmazonRDS/latest/UserGuide/USER_DeleteInstance.html",
    "ct_create": f"{_D}/awscloudtrail/latest/userguide/cloudtrail-create-and-update-a-trail.html",
    "ct_validation": f"{_D}/awscloudtrail/latest/userguide/cloudtrail-log-file-validation-intro.html",
    "ct_kms": f"{_D}/awscloudtrail/latest/userguide/encrypting-cloudtrail-log-files-with-aws-kms.html",
    "ct_cwl": f"{_D}/awscloudtrail/latest/userguide/send-cloudtrail-events-to-cloudwatch-logs.html",
    "ebs_encryption": f"{_D}/ebs/latest/userguide/ebs-encryption.html",
    "ebs_snapshot_share": f"{_D}/ebs/latest/userguide/ebs-modifying-snapshot-permissions.html",
    "ec2_imdsv2": f"{_D}/AWSEC2/latest/UserGuide/configuring-IMDS-existing-instances.html",
    "ec2_imds": f"{_D}/AWSEC2/latest/UserGuide/configuring-instance-metadata-service.html",
    "ec2_public_ip": f"{_D}/AWSEC2/latest/UserGuide/using-instance-addressing.html",
    "vpc_nat": f"{_D}/vpc/latest/userguide/vpc-nat-gateway.html",
    "kms_rotation": f"{_D}/kms/latest/developerguide/rotate-keys.html",
    "lambda_url_auth": f"{_D}/lambda/latest/dg/urls-auth.html",
    "lambda_policy": f"{_D}/lambda/latest/dg/access-control-resource-based.html",
    "lambda_runtimes": f"{_D}/lambda/latest/dg/lambda-runtimes.html",
    "vpc_default": f"{_D}/vpc/latest/userguide/default-vpc.html",
    "vpc_flow_logs": f"{_D}/vpc/latest/userguide/flow-logs.html",
}


def _r(summary, steps, verify, refs):
    return {"summary": summary, "steps": list(steps), "verify": list(verify),
            "references": [DOCS[k] for k in refs]}


def _sg_port(port, proto_name, advice, extra_ref=()):
    return _r(
        f"Inbound {proto_name} (TCP {port}) is reachable from 0.0.0.0/0 or ::/0. "
        f"{advice}",
        [
            "Open the EC2 console, Security Groups, and select the flagged group.",
            f"On the Inbound rules tab, find the rule allowing port {port} "
            "from 0.0.0.0/0 and/or ::/0.",
            "Edit the rule and replace the open source with specific trusted "
            "CIDR ranges or a security group reference.",
            "Delete the rule entirely if nothing legitimately needs this port "
            "from outside the VPC.",
            "Save the rules.",
        ],
        [
            "aws ec2 describe-security-groups --group-ids <group-id> "
            "--query \"SecurityGroups[].IpPermissions\"",
            f"Confirm no permission covering port {port} lists 0.0.0.0/0 or ::/0.",
            "Re-run the scan and confirm this finding is marked Resolved.",
        ],
        ("sg", "sg_rules") + tuple(extra_ref),
    )


_DB_ADVICE = ("Databases should only accept connections from application "
              "tiers inside the VPC; reference the application security "
              "group instead of an IP range.")

REMEDIATION = {
    # ---------------------------------------------------------------- S3
    "S3-001": _r(
        "The bucket ACL grants access to AllUsers or AuthenticatedUsers, "
        "making objects readable (or writable) by anyone. Remove the public "
        "grants and enforce Block Public Access.",
        ["Open the S3 console and select the bucket.",
         "On the Permissions tab, edit the Access control list (ACL).",
         "Remove every grant to 'Everyone (public access)' and "
         "'Authenticated users group (anyone with an AWS account)'.",
         "Under Object Ownership, choose 'Bucket owner enforced' to disable "
         "ACLs entirely where the workload allows it.",
         "Enable all four Block Public Access settings on the bucket."],
        ["aws s3api get-bucket-acl --bucket <bucket>",
         "Confirm no Grantee URI ends in /global/AllUsers or "
         "/global/AuthenticatedUsers.",
         "Re-run the scan and confirm this finding is marked Resolved."],
        ("s3_acl", "s3_bpa")),
    "S3-002": _r(
        "The bucket policy contains an Allow statement with Principal '*' "
        "and no restricting condition, so anyone can perform the listed "
        "actions.",
        ["Open the S3 console, select the bucket, Permissions tab, Bucket policy.",
         "Find each Allow statement whose Principal is \"*\" or {\"AWS\": \"*\"}.",
         "Replace the wildcard with the specific account, role or service "
         "principal that needs access, or add a condition such as "
         "aws:SourceVpce, aws:SourceArn or aws:PrincipalOrgID.",
         "If the content must be public, serve it through CloudFront with "
         "Origin Access Control instead of a public bucket.",
         "Save the policy and enable Block Public Access."],
        ["aws s3api get-bucket-policy-status --bucket <bucket>",
         "Confirm PolicyStatus.IsPublic is false.",
         "Re-run the scan and confirm this finding is marked Resolved."],
        ("s3_policy", "s3_bpa")),
    "S3-003": _r(
        "Versioning is off, so overwritten or deleted objects cannot be "
        "recovered. Enable versioning to keep prior object versions.",
        ["Open the S3 console, select the bucket, Properties tab.",
         "Under Bucket Versioning choose Edit, select Enable, and save.",
         "Add a lifecycle rule to expire noncurrent versions after a "
         "retention period to control storage cost."],
        ["aws s3api get-bucket-versioning --bucket <bucket>",
         "Confirm Status is \"Enabled\".",
         "Re-run the scan and confirm this finding is marked Resolved."],
        ("s3_versioning",)),
    "S3-004": _r(
        "No default encryption configuration was returned for the bucket. "
        "Configure SSE-S3 or SSE-KMS as the default so every new object is "
        "encrypted at rest.",
        ["Open the S3 console, select the bucket, Properties tab.",
         "Under Default encryption choose Edit.",
         "Select SSE-S3, or SSE-KMS with a customer managed key if you need "
         "key-level access control and audit.",
         "Enable Bucket Key when using SSE-KMS to reduce KMS request cost, "
         "and save.",
         "Existing objects are not re-encrypted; copy them in place if "
         "they must be encrypted."],
        ["aws s3api get-bucket-encryption --bucket <bucket>",
         "Confirm a ServerSideEncryptionConfiguration rule is returned.",
         "Re-run the scan and confirm this finding is marked Resolved."],
        ("s3_encryption",)),
    "S3-005": _r(
        "One or more of the four bucket-level Block Public Access settings "
        "is off, so a future ACL or policy change could expose the bucket.",
        ["Open the S3 console, select the bucket, Permissions tab.",
         "Under Block public access (bucket settings) choose Edit.",
         "Turn on BlockPublicAcls, IgnorePublicAcls, BlockPublicPolicy and "
         "RestrictPublicBuckets, and save.",
         "Consider enabling Block Public Access at the account level as well."],
        ["aws s3api get-public-access-block --bucket <bucket>",
         "Confirm all four settings are true.",
         "Re-run the scan and confirm this finding is marked Resolved."],
        ("s3_bpa",)),
    "S3-006": _r(
        "Server access logging is disabled, so requests to the bucket are "
        "not recorded for audit or incident response.",
        ["Create (or choose) a dedicated log bucket in the same region that "
         "is not itself logged to avoid loops.",
         "Open the source bucket, Properties tab, Server access logging, Edit.",
         "Enable logging, choose the target bucket and a prefix, and save.",
         "Make sure the target bucket policy allows the "
         "logging.s3.amazonaws.com service principal to write."],
        ["aws s3api get-bucket-logging --bucket <bucket>",
         "Confirm LoggingEnabled.TargetBucket is set.",
         "Re-run the scan and confirm this finding is marked Resolved."],
        ("s3_logging",)),
    "S3-007": _r(
        "The bucket is versioned but MFA delete is off, so a compromised "
        "credential can permanently delete versions or suspend versioning.",
        ["MFA delete can only be enabled by the root user with its MFA "
         "device, using the CLI or API (not the console).",
         "Run: aws s3api put-bucket-versioning --bucket <bucket> "
         "--versioning-configuration Status=Enabled,MFADelete=Enabled "
         "--mfa \"<root-mfa-serial> <code>\"",
         "Where root-user operations are impractical, use S3 Object Lock "
         "as an alternative protection against deletion."],
        ["aws s3api get-bucket-versioning --bucket <bucket>",
         "Confirm MFADelete is \"Enabled\".",
         "Re-run the scan and confirm this finding is marked Resolved."],
        ("s3_mfa_delete",)),
    # --------------------------------------------------------------- IAM
    "IAM-001": _r(
        "The IAM user has a console password but no MFA device, so a "
        "leaked password alone grants access.",
        ["Open the IAM console, Users, and select the user.",
         "On the Security credentials tab, choose Assign MFA device.",
         "Register a passkey/security key, or a virtual authenticator app.",
         "Consider an IAM policy that denies actions when "
         "aws:MultiFactorAuthPresent is false.",
         "Prefer IAM Identity Center for human users instead of IAM users."],
        ["aws iam list-mfa-devices --user-name <user>",
         "Confirm at least one device is listed.",
         "Re-run the scan and confirm this finding is marked Resolved."],
        ("iam_mfa",)),
    "IAM-002": _r(
        "An active access key is older than 90 days. Long-lived keys "
        "increase the window in which a leaked key is usable.",
        ["Create a second access key for the user "
         "(aws iam create-access-key --user-name <user>).",
         "Update every application or profile that uses the old key.",
         "Deactivate the old key "
         "(aws iam update-access-key --status Inactive ...) and monitor "
         "for failures.",
         "Delete the old key once nothing depends on it.",
         "Prefer IAM roles or IAM Identity Center over long-lived keys."],
        ["aws iam list-access-keys --user-name <user>",
         "Confirm every Active key has a CreateDate within 90 days.",
         "Re-run the scan and confirm this finding is marked Resolved."],
        ("iam_keys",)),
    "IAM-003": _r(
        "The AWS managed AdministratorAccess policy is attached directly to "
        "a user, granting full control of the account.",
        ["Identify which actions the user actually needs (IAM Access "
         "Analyzer policy generation or last-accessed data can help).",
         "Create or attach a least-privilege policy covering only those actions.",
         "Detach AdministratorAccess from the user "
         "(aws iam detach-user-policy ...).",
         "For genuine administrators, use a role assumed with MFA instead "
         "of a permanent user attachment."],
        ["aws iam list-attached-user-policies --user-name <user>",
         "Confirm AdministratorAccess is no longer listed.",
         "Re-run the scan and confirm this finding is marked Resolved."],
        ("iam_best",)),
    "IAM-004": _r(
        "The account has no IAM password policy, so IAM users may set "
        "short or reused passwords.",
        ["Open the IAM console, Account settings, Password policy, Edit.",
         "Set minimum length to at least 14 characters.",
         "Enable 'Prevent password reuse' with 24 remembered passwords.",
         "Save. CLI: aws iam update-account-password-policy "
         "--minimum-password-length 14 --password-reuse-prevention 24"],
        ["aws iam get-account-password-policy",
         "Confirm the policy is returned with the values above.",
         "Re-run the scan and confirm this finding is marked Resolved."],
        ("iam_pw_policy",)),
    "IAM-005": _r(
        "A password policy exists but is weaker than the CIS baseline "
        "(minimum length 14, reuse prevention 24).",
        ["Open the IAM console, Account settings, Password policy, Edit.",
         "Raise minimum length to 14 or more.",
         "Set password reuse prevention to 24.",
         "Save the policy; it applies at each user's next password change."],
        ["aws iam get-account-password-policy",
         "Confirm MinimumPasswordLength >= 14 and PasswordReusePrevention = 24.",
         "Re-run the scan and confirm this finding is marked Resolved."],
        ("iam_pw_policy",)),
    "IAM-006": _r(
        "The root user has access keys. Root keys cannot be restricted by "
        "IAM policy, so a leak means full account compromise.",
        ["Sign in as the root user and open Security credentials.",
         "Check whether anything uses the keys (last used date); move that "
         "workload to an IAM role.",
         "Deactivate, then delete, every root access key."],
        ["aws iam get-account-summary",
         "Confirm AccountAccessKeysPresent is 0.",
         "Re-run the scan and confirm this finding is marked Resolved."],
        ("iam_root",)),
    "IAM-007": _r(
        "The root user has no MFA, so the account's most powerful identity "
        "is protected only by a password.",
        ["Sign in as the root user and open Security credentials.",
         "Under Multi-factor authentication choose Assign MFA device.",
         "Prefer a hardware security key; store it securely with a "
         "documented break-glass procedure."],
        ["aws iam get-account-summary",
         "Confirm AccountMFAEnabled is 1.",
         "Re-run the scan and confirm this finding is marked Resolved."],
        ("iam_root", "iam_mfa")),
    "IAM-008": _r(
        "The user has a password or active access key that has not been "
        "used for 45 days or more. Unused credentials are pure exposure.",
        ["Generate a credential report (aws iam generate-credential-report) "
         "and confirm last-used dates.",
         "Deactivate unused access keys and remove unused console passwords "
         "(aws iam delete-login-profile --user-name <user>).",
         "Remove the user entirely if it is no longer needed."],
        ["aws iam get-credential-report",
         "Confirm no enabled credential has last-used older than 45 days.",
         "Re-run the scan and confirm this finding is marked Resolved."],
        ("iam_unused", "iam_keys")),
    "IAM-009": _r(
        "An inline policy on a user, group or role allows Action '*' on "
        "Resource '*', i.e. full administrator access hidden in an inline "
        "policy.",
        ["Open the IAM console and the flagged user, group or role.",
         "On the Permissions tab, open the inline policy.",
         "Replace the \"Action\": \"*\" / \"Resource\": \"*\" statement with "
         "the specific actions and resource ARNs required.",
         "Prefer customer managed policies over inline policies so they "
         "can be reviewed and reused."],
        ["aws iam get-<user|group|role>-policy --<entity>-name <name> "
         "--policy-name <policy>",
         "Confirm no Allow statement has both Action and Resource set to '*'.",
         "Re-run the scan and confirm this finding is marked Resolved."],
        ("iam_best",)),
    # --------------------------------------------------- Security Groups
    "SG-001": _r(
        "The security group allows all protocols and ports (IpProtocol -1) "
        "from 0.0.0.0/0 or ::/0, exposing every listening service.",
        ["Open the EC2 console, Security Groups, and select the group.",
         "On Inbound rules, find the 'All traffic' rule with source "
         "0.0.0.0/0 or ::/0.",
         "Delete it and add rules only for the specific ports the workload "
         "serves (for example 443).",
         "Restrict each remaining rule's source to trusted CIDRs or "
         "security groups.",
         "Save the rules."],
        ["aws ec2 describe-security-groups --group-ids <group-id>",
         "Confirm no permission has IpProtocol \"-1\" with 0.0.0.0/0 or ::/0.",
         "Re-run the scan and confirm this finding is marked Resolved."],
        ("sg", "sg_rules")),
    "SG-002": _r(
        "The security group is not attached to any network interface. "
        "Unused groups add clutter and can be attached later by mistake "
        "with stale, permissive rules.",
        ["Confirm the group is truly unused: check network interfaces, "
         "launch templates, and references from other security groups.",
         "Delete it: aws ec2 delete-security-group --group-id <group-id>.",
         "The default security group of a VPC cannot be deleted; remove "
         "its rules instead."],
        ["aws ec2 describe-network-interfaces "
         "--filters Name=group-id,Values=<group-id>",
         "Confirm no interfaces are returned, or the group no longer exists.",
         "Re-run the scan and confirm this finding is marked Resolved."],
        ("sg",)),
    "SG-003": _r(
        "An inbound rule opens a wide port range to the internet, exposing "
        "services you may not know are listening.",
        ["Open the EC2 console, Security Groups, and select the group.",
         "Find the inbound rule whose port range is wide and whose source "
         "is 0.0.0.0/0 or ::/0.",
         "Replace it with individual rules for only the ports the workload "
         "needs.",
         "Restrict sources to trusted CIDRs or security groups where possible."],
        ["aws ec2 describe-security-groups --group-ids <group-id>",
         "Confirm no internet-open rule spans a wide FromPort-ToPort range.",
         "Re-run the scan and confirm this finding is marked Resolved."],
        ("sg", "sg_rules")),
    "SG-PORT-21": _sg_port(21, "FTP", "FTP sends credentials in clear text; "
                           "replace it with SFTP or S3, and never expose it publicly."),
    "SG-PORT-22": _sg_port(22, "SSH", "Restrict SSH to trusted IPs, a VPN or "
                           "bastion host, or remove it and use SSM Session Manager.",
                           ("ssm_session",)),
    "SG-PORT-23": _sg_port(23, "Telnet", "Telnet is unencrypted; delete the rule "
                           "and use SSH or Session Manager instead.", ("ssm_session",)),
    "SG-PORT-445": _sg_port(445, "SMB", "SMB is a common ransomware and worm "
                            "vector and should never be internet-facing; delete the rule."),
    "SG-PORT-1433": _sg_port(1433, "Microsoft SQL Server", _DB_ADVICE, ("rds_vpc",)),
    "SG-PORT-3306": _sg_port(3306, "MySQL/MariaDB", _DB_ADVICE, ("rds_vpc",)),
    "SG-PORT-3389": _sg_port(3389, "RDP", "Restrict RDP to trusted IPs via a "
                             "VPN or bastion, or use Session Manager port forwarding.",
                             ("ssm_session",)),
    "SG-PORT-5432": _sg_port(5432, "PostgreSQL", _DB_ADVICE, ("rds_vpc",)),
    "SG-PORT-6379": _sg_port(6379, "Redis", "Redis has weak default "
                             "authentication; allow only application security "
                             "groups and enable AUTH and in-transit encryption."),
    "SG-PORT-9200": _sg_port(9200, "Elasticsearch/OpenSearch HTTP", "Search "
                             "clusters expose all indexed data over HTTP; keep "
                             "them in private subnets behind authentication."),
    "SG-PORT-27017": _sg_port(27017, "MongoDB", "Allow only application security "
                              "groups and make sure MongoDB authentication is enabled."),
    # --------------------------------------------------------------- RDS
    "RDS-001": _r(
        "PubliclyAccessible is true, so the instance has a public DNS "
        "address reachable from outside the VPC (subject to security groups).",
        ["Open the RDS console, select the instance, choose Modify.",
         "Under Connectivity, Additional configuration, set Public access "
         "to 'Not publicly accessible'.",
         "Apply immediately or in the next maintenance window.",
         "Make sure the DB subnet group uses private subnets and the "
         "security group allows only application sources."],
        ["aws rds describe-db-instances --db-instance-identifier <db> "
         "--query \"DBInstances[].PubliclyAccessible\"",
         "Confirm the value is false.",
         "Re-run the scan and confirm this finding is marked Resolved."],
        ("rds_vpc",)),
    "RDS-002": _r(
        "Storage encryption is off. Encryption cannot be enabled in place "
        "on an existing RDS instance; migrate through an encrypted snapshot.",
        ["Take a manual snapshot of the instance.",
         "Copy the snapshot with encryption enabled, choosing a KMS key.",
         "Restore a new DB instance from the encrypted snapshot.",
         "Switch applications to the new endpoint, then retire the "
         "unencrypted instance after validation."],
        ["aws rds describe-db-instances --db-instance-identifier <new-db> "
         "--query \"DBInstances[].StorageEncrypted\"",
         "Confirm the value is true.",
         "Re-run the scan; the old instance's finding resolves once it is deleted."],
        ("rds_encryption",)),
    "RDS-003": _r(
        "Automated backups are disabled (retention period 0), so there is "
        "no point-in-time recovery.",
        ["Open the RDS console, select the instance, choose Modify.",
         "Set Backup retention period to at least 7 days.",
         "Choose a backup window outside peak hours and apply."],
        ["aws rds describe-db-instances --db-instance-identifier <db> "
         "--query \"DBInstances[].BackupRetentionPeriod\"",
         "Confirm the value is 7 or more.",
         "Re-run the scan and confirm this finding is marked Resolved."],
        ("rds_backups",)),
    "RDS-004": _r(
        "Multi-AZ is disabled, so an Availability Zone failure takes the "
        "database offline.",
        ["Open the RDS console, select the instance, choose Modify.",
         "Under Availability and durability, choose a Multi-AZ deployment.",
         "Apply during a maintenance window; conversion may briefly "
         "affect performance."],
        ["aws rds describe-db-instances --db-instance-identifier <db> "
         "--query \"DBInstances[].MultiAZ\"",
         "Confirm the value is true.",
         "Re-run the scan and confirm this finding is marked Resolved."],
        ("rds_multiaz",)),
    "RDS-005": _r(
        "Auto minor version upgrade is off, so security patches in minor "
        "engine versions are not applied automatically.",
        ["Open the RDS console, select the instance, choose Modify.",
         "Under Maintenance, enable Auto minor version upgrade.",
         "Confirm the maintenance window suits your workload and apply."],
        ["aws rds describe-db-instances --db-instance-identifier <db> "
         "--query \"DBInstances[].AutoMinorVersionUpgrade\"",
         "Confirm the value is true.",
         "Re-run the scan and confirm this finding is marked Resolved."],
        ("rds_upgrade",)),
    "RDS-006": _r(
        "Deletion protection is off, so the instance can be deleted by a "
        "single API call or console action.",
        ["Open the RDS console, select the instance, choose Modify.",
         "Enable Deletion protection and apply immediately."],
        ["aws rds describe-db-instances --db-instance-identifier <db> "
         "--query \"DBInstances[].DeletionProtection\"",
         "Confirm the value is true.",
         "Re-run the scan and confirm this finding is marked Resolved."],
        ("rds_delete",)),
    # -------------------------------------------------------- CloudTrail
    "CT-001": _r(
        "No CloudTrail trail exists, so API activity in the account is not "
        "durably recorded beyond the 90-day event history.",
        ["Open the CloudTrail console and choose Create trail.",
         "Apply it to all regions, and to all accounts if using Organizations.",
         "Choose an S3 bucket dedicated to logs, enable log file validation "
         "and SSE-KMS encryption.",
         "Optionally send events to CloudWatch Logs for alerting."],
        ["aws cloudtrail describe-trails",
         "Confirm a trail with IsMultiRegionTrail true is returned.",
         "Re-run the scan and confirm this finding is marked Resolved."],
        ("ct_create",)),
    "CT-002": _r(
        "The trail exists but logging is stopped, so no events are being "
        "delivered.",
        ["Open the CloudTrail console and select the trail.",
         "Choose Start logging (CLI: aws cloudtrail start-logging --name <trail>).",
         "Investigate who stopped logging using CloudTrail event history "
         "(StopLogging event)."],
        ["aws cloudtrail get-trail-status --name <trail>",
         "Confirm IsLogging is true.",
         "Re-run the scan and confirm this finding is marked Resolved."],
        ("ct_create",)),
    "CT-003": _r(
        "Log file integrity validation is off, so tampering with delivered "
        "log files cannot be detected.",
        ["Open the CloudTrail console, select the trail, choose Edit.",
         "Under Additional settings, enable Log file validation and save "
         "(CLI: aws cloudtrail update-trail --name <trail> "
         "--enable-log-file-validation)."],
        ["aws cloudtrail describe-trails --trail-name-list <trail>",
         "Confirm LogFileValidationEnabled is true.",
         "Re-run the scan and confirm this finding is marked Resolved."],
        ("ct_validation",)),
    "CT-004": _r(
        "The trail only records its home region, so activity in other "
        "regions goes unlogged.",
        ["Open the CloudTrail console, select the trail, choose Edit.",
         "Enable multi-region (CLI: aws cloudtrail update-trail --name "
         "<trail> --is-multi-region-trail) and save."],
        ["aws cloudtrail describe-trails --trail-name-list <trail>",
         "Confirm IsMultiRegionTrail is true.",
         "Re-run the scan and confirm this finding is marked Resolved."],
        ("ct_create",)),
    "CT-005": _r(
        "Trail log files use only default S3 encryption, not SSE-KMS with "
        "a customer managed key, so access to logs cannot be separately "
        "controlled and audited.",
        ["Create a customer managed KMS key whose key policy allows "
         "cloudtrail.amazonaws.com to encrypt and your log readers to decrypt.",
         "Open the trail, choose Edit, enable Log file SSE-KMS encryption "
         "and select the key.",
         "Save the trail."],
        ["aws cloudtrail describe-trails --trail-name-list <trail>",
         "Confirm KmsKeyId is set.",
         "Re-run the scan and confirm this finding is marked Resolved."],
        ("ct_kms",)),
    "CT-006": _r(
        "The trail does not deliver to CloudWatch Logs, so there is no "
        "real-time metric filtering or alarming on API activity.",
        ["Open the trail, choose Edit under CloudWatch Logs.",
         "Enable it, create or choose a log group, and let CloudTrail "
         "create the IAM role (or supply one).",
         "Add metric filters and alarms for key events (root use, IAM "
         "changes, console sign-in failures)."],
        ["aws cloudtrail describe-trails --trail-name-list <trail>",
         "Confirm CloudWatchLogsLogGroupArn is set.",
         "Re-run the scan and confirm this finding is marked Resolved."],
        ("ct_cwl",)),
    # --------------------------------------------------------------- EBS
    "EBS-001": _r(
        "The volume is unencrypted. EBS volumes cannot be encrypted in "
        "place; migrate the data through an encrypted snapshot copy.",
        ["Create a snapshot of the volume.",
         "Copy the snapshot with encryption enabled and a KMS key.",
         "Create a new volume from the encrypted snapshot in the same AZ.",
         "Stop the instance, detach the old volume, attach the new one at "
         "the same device name, and start the instance.",
         "Delete the old volume once validated, and enable EBS encryption "
         "by default to prevent recurrence."],
        ["aws ec2 describe-volumes --volume-ids <new-volume-id> "
         "--query \"Volumes[].Encrypted\"",
         "Confirm the value is true.",
         "Re-run the scan; the finding resolves once the old volume is deleted."],
        ("ebs_encryption",)),
    "EBS-002": _r(
        "The snapshot's createVolumePermission includes group 'all', so "
        "any AWS account can copy it and read its data.",
        ["Open the EC2 console, Snapshots, and select the snapshot.",
         "Choose Actions, Modify permissions, and select Private.",
         "CLI: aws ec2 modify-snapshot-attribute --snapshot-id <id> "
         "--attribute createVolumePermission --operation-type remove "
         "--group-names all",
         "Share with specific account IDs only if required.",
         "Consider enabling 'Block public access for snapshots' for the region."],
        ["aws ec2 describe-snapshot-attribute --snapshot-id <id> "
         "--attribute createVolumePermission",
         "Confirm no entry has Group \"all\".",
         "Re-run the scan and confirm this finding is marked Resolved."],
        ("ebs_snapshot_share",)),
    "EBS-003": _r(
        "The snapshot is unencrypted. Create an encrypted copy and remove "
        "the unencrypted original.",
        ["Select the snapshot and choose Actions, Copy snapshot.",
         "Enable encryption and choose a KMS key.",
         "Update anything that references the old snapshot ID (AMIs, "
         "backup plans) to the new one.",
         "Delete the unencrypted snapshot after validation."],
        ["aws ec2 describe-snapshots --snapshot-ids <new-id> "
         "--query \"Snapshots[].Encrypted\"",
         "Confirm the value is true.",
         "Re-run the scan; the finding resolves once the original is deleted."],
        ("ebs_encryption",)),
    "EBS-004": _r(
        "EBS encryption by default is off in this region, so new volumes "
        "and snapshot copies may be created unencrypted.",
        ["Open the EC2 console in this region, EC2 Dashboard, "
         "Account attributes, Data protection and security.",
         "Choose Manage and enable 'Always encrypt new EBS volumes'.",
         "CLI: aws ec2 enable-ebs-encryption-by-default --region <region>",
         "Repeat for every region you use; existing volumes are unaffected."],
        ["aws ec2 get-ebs-encryption-by-default --region <region>",
         "Confirm EbsEncryptionByDefault is true.",
         "Re-run the scan and confirm this finding is marked Resolved."],
        ("ebs_encryption",)),
    # --------------------------------------------------------------- EC2
    "EC2-001": _r(
        "The instance metadata service accepts IMDSv1 requests "
        "(HttpTokens is optional). IMDSv1 needs no session token, so a "
        "server-side request forgery (SSRF) bug in an application can read "
        "the instance role's temporary credentials. Require IMDSv2.",
        ["Check that the software on the instance supports IMDSv2 (current "
         "AWS SDKs and CLI versions do). The CloudWatch metric "
         "MetadataNoToken shows whether anything still uses IMDSv1.",
         "Open the EC2 console, select the instance, then Actions, "
         "Instance settings, Modify instance metadata options.",
         "Set IMDSv2 to Required and save.",
         "CLI: aws ec2 modify-instance-metadata-options --instance-id <id> "
         "--http-tokens required --http-endpoint enabled",
         "Set the same option in launch templates and AMI defaults so new "
         "instances start with IMDSv2 required."],
        ["aws ec2 describe-instances --instance-ids <id> "
         "--query \"Reservations[].Instances[].MetadataOptions\"",
         "Confirm HttpTokens is \"required\".",
         "Re-run the scan and confirm this finding is marked Resolved."],
        ("ec2_imdsv2", "ec2_imds")),
    "EC2-002": _r(
        "The instance has a public IPv4 address, so it can be reached from "
        "the internet wherever its security groups allow. A public IP is not "
        "a vulnerability by itself, but most workloads do not need one.",
        ["Confirm whether the instance must be reachable from the internet.",
         "If not, move the workload to a private subnet and reach it through "
         "a load balancer, and use a NAT gateway for outbound traffic.",
         "For administration, use Systems Manager Session Manager instead of "
         "SSH or RDP over a public IP.",
         "In public subnets that should not hand out addresses, turn off "
         "'Auto-assign public IPv4 address' on the subnet.",
         "If public exposure is intended, make sure its security groups only "
         "open the ports it serves."],
        ["aws ec2 describe-instances --instance-ids <id> "
         "--query \"Reservations[].Instances[].PublicIpAddress\"",
         "Confirm the result is empty.",
         "Re-run the scan and confirm this finding is marked Resolved."],
        ("ec2_public_ip", "vpc_nat", "ssm_session")),
    # --------------------------------------------------------------- KMS
    "KMS-001": _r(
        "Automatic rotation is disabled on this customer managed symmetric "
        "key, so the same key material is used indefinitely.",
        ["Open the KMS console, Customer managed keys, and select the key.",
         "On the Key rotation tab, enable automatic rotation and save.",
         "CLI: aws kms enable-key-rotation --key-id <key-id>",
         "Rotation keeps old material for decryption, so no re-encryption "
         "is needed."],
        ["aws kms get-key-rotation-status --key-id <key-id>",
         "Confirm KeyRotationEnabled is true.",
         "Re-run the scan and confirm this finding is marked Resolved."],
        ("kms_rotation",)),
    # ------------------------------------------------------------ Lambda
    "LAMBDA-001": _r(
        "The function URL uses AuthType NONE, so anyone on the internet "
        "can invoke the function.",
        ["Open the Lambda console, the function, Configuration, Function URL.",
         "Choose Edit and set Auth type to AWS_IAM, then grant "
         "lambda:InvokeFunctionUrl only to required principals.",
         "If the URL is not needed, delete it.",
         "If public access is intended, put it behind API Gateway or "
         "CloudFront with authentication and throttling."],
        ["aws lambda get-function-url-config --function-name <fn>",
         "Confirm AuthType is AWS_IAM, or that no URL config exists.",
         "Re-run the scan and confirm this finding is marked Resolved."],
        ("lambda_url_auth",)),
    "LAMBDA-002": _r(
        "The function's resource-based policy allows Principal '*' to "
        "invoke it without a restricting condition.",
        ["Run aws lambda get-policy --function-name <fn> and find "
         "statements with Principal \"*\".",
         "Remove them: aws lambda remove-permission --function-name <fn> "
         "--statement-id <sid>.",
         "Re-add permission for the specific service or account, with "
         "--source-arn / --source-account for service principals."],
        ["aws lambda get-policy --function-name <fn>",
         "Confirm no Allow statement has an unconditioned Principal \"*\".",
         "Re-run the scan and confirm this finding is marked Resolved."],
        ("lambda_policy",)),
    "LAMBDA-003": _r(
        "The function uses a runtime that AWS has deprecated, so it no "
        "longer receives security patches.",
        ["Check the Lambda runtimes page for the current supported version "
         "of the language.",
         "Update and test the code and dependencies against that version.",
         "Change the runtime under Code, Runtime settings (or "
         "aws lambda update-function-configuration --runtime <runtime>).",
         "Publish a new version and move aliases to it."],
        ["aws lambda get-function-configuration --function-name <fn> "
         "--query Runtime",
         "Confirm the runtime is not on the deprecated list.",
         "Re-run the scan and confirm this finding is marked Resolved."],
        ("lambda_runtimes",)),
    # --------------------------------------------------------------- VPC
    "VPC-001": _r(
        "Resources run in the default VPC, whose subnets assign public IPs "
        "by default and which is not designed for your network boundaries.",
        ["Design a purpose-built VPC with private subnets for workloads.",
         "Migrate the network interfaces/instances in the default VPC to it.",
         "Once empty, delete the default VPC (it can be recreated later "
         "with aws ec2 create-default-vpc if needed)."],
        ["aws ec2 describe-network-interfaces "
         "--filters Name=vpc-id,Values=<default-vpc-id>",
         "Confirm no interfaces remain.",
         "Re-run the scan and confirm this finding is marked Resolved."],
        ("vpc_default",)),
    "VPC-002": _r(
        "The VPC has no active flow log, so there is no record of network "
        "traffic for investigation.",
        ["Open the VPC console, select the VPC, Flow logs tab, Create flow log.",
         "Set filter to Reject (minimum) or All.",
         "Choose CloudWatch Logs or S3 as the destination with an "
         "appropriate IAM role and retention.",
         "Create the flow log."],
        ["aws ec2 describe-flow-logs --filter Name=resource-id,Values=<vpc-id>",
         "Confirm an ACTIVE flow log is returned.",
         "Re-run the scan and confirm this finding is marked Resolved."],
        ("vpc_flow_logs",)),
}


def remediation_for(rule_id):
    """Structured guidance with CIS references, or None for unknown rules."""
    entry = REMEDIATION.get(rule_id)
    if entry is None:
        return None
    cis = RULES[rule_id][3] if rule_id in RULES else ""
    return {**entry,
            "cis": f"{CIS_BENCHMARK} {cis}" if cis else ""}
