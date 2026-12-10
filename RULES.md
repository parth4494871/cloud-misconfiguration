# Rule Catalogue

Compliance references use the CIS AWS Foundations Benchmark v1.5.0. `-` means no direct CIS control maps to the rule.

Generated from `scanners/rules.py` (`python -m scanners.rules > RULES.md`). Edit the catalogue, not this file.


## S3

| Rule ID | Severity | Description | Remediation | CIS |
|---|---|---|---|---|
| `S3-001` | CRITICAL | Bucket has public ACL | Remove AllUsers/AuthenticatedUsers grants and enable Block Public Access. | 2.1.5 |
| `S3-002` | CRITICAL | Bucket policy allows public access | Remove statements with Principal '*' or scope them with conditions. | 2.1.5 |
| `S3-003` | MEDIUM | Bucket versioning is disabled | Enable bucket versioning. | - |
| `S3-004` | MEDIUM | Default encryption is not configured | Configure default SSE-S3 or SSE-KMS encryption on the bucket. | 2.1.1 |
| `S3-005` | HIGH | Block Public Access is not fully enabled | Enable all four Block Public Access settings on the bucket. | 2.1.5 |
| `S3-006` | LOW | Server access logging is disabled | Enable server access logging to a dedicated log bucket. | 3.6 |
| `S3-007` | LOW | MFA delete is not enabled on a versioned bucket | Enable MFA delete using the root account credentials. | 2.1.3 |

## IAM

| Rule ID | Severity | Description | Remediation | CIS |
|---|---|---|---|---|
| `IAM-001` | HIGH | User has no MFA enabled | Enable MFA for every user with console access. | 1.10 |
| `IAM-002` | MEDIUM | Access key older than 90 days | Rotate the access key and deactivate the old one. | 1.14 |
| `IAM-003` | CRITICAL | User has AdministratorAccess policy | Replace administrator access with least-privilege policies. | 1.16 |
| `IAM-004` | HIGH | No account password policy | Create a password policy (min length 14, reuse prevention 24). | 1.8 |
| `IAM-005` | MEDIUM | Password policy is weak | Require min length 14 and prevent reuse of the last 24 passwords. | 1.8, 1.9 |
| `IAM-006` | CRITICAL | Root account has access keys | Delete all root account access keys. | 1.4 |
| `IAM-007` | CRITICAL | Root account has no MFA | Enable MFA (preferably hardware) on the root account. | 1.5 |
| `IAM-008` | MEDIUM | Credentials unused for 45+ days | Disable or remove passwords and access keys unused for 45 days. | 1.12 |
| `IAM-009` | CRITICAL | Inline policy grants full '*:*' access | Remove the wildcard statement and grant only required actions. | 1.16 |

## Security Groups

| Rule ID | Severity | Description | Remediation | CIS |
|---|---|---|---|---|
| `SG-001` | CRITICAL | All traffic open to the internet | Restrict inbound rules to required ports and trusted sources. | 5.2, 5.3 |
| `SG-002` | LOW | Security group is unused | Delete security groups not attached to any network interface. | - |
| `SG-003` | HIGH | Wide port range open to the internet | Replace the range with the specific ports the workload needs. | 5.2, 5.3 |
| `SG-PORT-21` | HIGH | FTP (21) open to the internet | Restrict port 21 to trusted ranges or use SFTP. | 5.2, 5.3 |
| `SG-PORT-22` | CRITICAL | SSH (22) open to the internet | Restrict port 22 to trusted ranges or use SSM Session Manager. | 5.2, 5.3 |
| `SG-PORT-23` | CRITICAL | Telnet (23) open to the internet | Close port 23; Telnet sends credentials in clear text. | 5.2, 5.3 |
| `SG-PORT-445` | CRITICAL | SMB (445) open to the internet | Close port 445 to the internet. | 5.2, 5.3 |
| `SG-PORT-1433` | HIGH | MSSQL (1433) open to the internet | Restrict database ports to application subnets. | 5.2, 5.3 |
| `SG-PORT-3306` | HIGH | MySQL (3306) open to the internet | Restrict database ports to application subnets. | 5.2, 5.3 |
| `SG-PORT-3389` | CRITICAL | RDP (3389) open to the internet | Restrict port 3389 to trusted ranges or use a bastion. | 5.2, 5.3 |
| `SG-PORT-5432` | HIGH | PostgreSQL (5432) open to the internet | Restrict database ports to application subnets. | 5.2, 5.3 |
| `SG-PORT-6379` | HIGH | Redis (6379) open to the internet | Restrict Redis to application subnets and enable AUTH. | 5.2, 5.3 |
| `SG-PORT-9200` | HIGH | Elasticsearch (9200) open to the internet | Restrict Elasticsearch to private subnets. | 5.2, 5.3 |
| `SG-PORT-27017` | HIGH | MongoDB (27017) open to the internet | Restrict MongoDB to private subnets and enable auth. | 5.2, 5.3 |

## RDS

| Rule ID | Severity | Description | Remediation | CIS |
|---|---|---|---|---|
| `RDS-001` | CRITICAL | Database is publicly accessible | Disable public accessibility and use private subnets. | 2.3.3 |
| `RDS-002` | HIGH | Database storage is not encrypted | Restore from an encrypted snapshot copy to an encrypted instance. | 2.3.1 |
| `RDS-003` | HIGH | Automated backups are disabled | Set a backup retention period of at least 7 days. | - |
| `RDS-004` | MEDIUM | Multi-AZ is disabled | Enable Multi-AZ deployment for production databases. | - |
| `RDS-005` | LOW | Auto minor version upgrade is disabled | Enable auto minor version upgrade. | 2.3.2 |
| `RDS-006` | MEDIUM | Deletion protection is disabled | Enable deletion protection. | - |

## CloudTrail

| Rule ID | Severity | Description | Remediation | CIS |
|---|---|---|---|---|
| `CT-001` | CRITICAL | No CloudTrail trails configured | Create a multi-region trail. | 3.1 |
| `CT-002` | CRITICAL | CloudTrail logging is disabled | Start logging on the trail. | 3.1 |
| `CT-003` | MEDIUM | Log file validation is disabled | Enable log file integrity validation. | 3.2 |
| `CT-004` | MEDIUM | Trail is not multi-region | Enable multi-region logging on the trail. | 3.1 |
| `CT-005` | MEDIUM | Trail logs are not encrypted with KMS | Configure SSE-KMS with a customer managed key for the trail. | 3.7 |
| `CT-006` | MEDIUM | Trail is not integrated with CloudWatch Logs | Send trail events to a CloudWatch Logs log group. | 3.4 |

## EBS

| Rule ID | Severity | Description | Remediation | CIS |
|---|---|---|---|---|
| `EBS-001` | HIGH | EBS volume is not encrypted | Migrate data to an encrypted volume via an encrypted snapshot copy. | 2.2.1 |
| `EBS-002` | CRITICAL | EBS snapshot is public | Remove the 'all' createVolumePermission from the snapshot. | - |
| `EBS-003` | MEDIUM | EBS snapshot is not encrypted | Copy the snapshot with encryption enabled and delete the original. | - |
| `EBS-004` | MEDIUM | EBS encryption by default is disabled | Enable EBS encryption by default in every region. | 2.2.1 |

## EC2

| Rule ID | Severity | Description | Remediation | CIS |
|---|---|---|---|---|
| `EC2-001` | HIGH | IMDSv2 is not enforced (IMDSv1 allowed) | Set the instance metadata option HttpTokens to required. | - |
| `EC2-002` | MEDIUM | Instance has a public IP address | Move the instance to a private subnet behind a load balancer or NAT, or confirm the exposure is intended. | - |

## KMS

| Rule ID | Severity | Description | Remediation | CIS |
|---|---|---|---|---|
| `KMS-001` | MEDIUM | Customer managed key rotation is disabled | Enable automatic annual key rotation. | 3.8 |

## Lambda

| Rule ID | Severity | Description | Remediation | CIS |
|---|---|---|---|---|
| `LAMBDA-001` | HIGH | Function URL has no authentication | Set the function URL AuthType to AWS_IAM or remove the URL. | - |
| `LAMBDA-002` | HIGH | Resource policy allows public invocation | Remove Principal '*' statements or add source conditions. | - |
| `LAMBDA-003` | MEDIUM | Function uses a deprecated runtime | Upgrade the function to a supported runtime. | - |

## VPC

| Rule ID | Severity | Description | Remediation | CIS |
|---|---|---|---|---|
| `VPC-001` | LOW | Default VPC is in use | Move workloads to a purpose-built VPC and delete the default VPC. | - |
| `VPC-002` | MEDIUM | VPC flow logs are disabled | Enable flow logs (at least REJECT traffic) for the VPC. | 3.9 |
