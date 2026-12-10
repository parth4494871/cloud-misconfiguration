# Cloud Misconfiguration Scanner — Phase 1 interface contract

Owner: Sarthak Jagtap

## AWS configuration

`AWSConfig` and `get_aws_config()` use five keys: `mode` (`localstack` or `aws`), `aws_access_key`, `aws_secret_key`, `region`, `endpoint_url`. The default local endpoint is `http://localhost:4566`; real AWS uses the SDK endpoint. `build_aws_config()` validates inputs, `validate_connection()` tests S3 list-buckets access, and `set_aws_config()` saves validated settings per user in server memory. `clear_aws_config(user_id)` removes settings on logout. Credentials reset on restart and are not sent to templates or stored in SQLite. Never log real secrets.

## Finding schema

Each new finding contains nine fields: `id` (stable rule ID), `severity` (CRITICAL/HIGH/MEDIUM/LOW), `service`, `issue`, `resource`, `impact`, `remediation`, `region` (configured scan region, not necessarily the resource's physical region), `detected_at` (UTC ISO 8601 timestamp). Old stored findings may lack new fields.

## Scanner base and registry

Subclass `BaseScanner` in `scanners/base.py`, set `name` and `aws_service`, implement `scan()`, append findings to `self.findings`, and use `record_error()` for check failures. `run()` returns a dictionary with `scanner`, `status`, `message`, `errors`, `findings`. Register the class in `SCANNER_REGISTRY` in `scanners/registry.py`; no scan-loop edits are necessary. Status is `ok`, `skipped` (deliberately unavailable), or `error` (failed checks). An execution failure is not a security finding.

## Scan API and database

`POST /api/scan` returns `scan_id`, `score`, `grade`, `findings`, `scanner_status`, `partial_scan`, `region`, `scan_duration_ms`. Each scanner status contains `status`, `message`, `errors`, `findings_count`. A scan with no successful scanner and no findings returns HTTP 503 and is not saved as a scored scan. Partial scan scores cover only collected findings. The three migration-safe columns in `scans` are `scanner_status` (JSON TEXT), `region` (TEXT), `scan_duration_ms` (INTEGER). Legacy records remain readable with coverage not recorded.

## Access

Public registration creates standard users only. Users can see only their own history, details and PDF reports. Existing trusted auditors/admins can view all scans. Missing scan: 404; unauthorized scan: 403. Review old privileged accounts created before the registration fix. Full RBAC and security hardening are Phase 4 work.

## Local development

Use a fresh virtual environment, install `requirements.txt`, run LocalStack Community 4.12 on loopback port 4566, run `python seed.py`, then `python app.py`. Use dummy `test` credentials only with LocalStack. Set `SECRET_KEY` in the environment for stable sessions; the random development fallback is temporary. `.env.example` is documentation, not automatically loaded.

## Limitations and handoff

RDS and CloudTrail are unavailable in the current Community demo, so they are skipped; test those rules separately using mocks or an authorized supported environment. LocalStack 4.12 is an older version for local testing only. Real AWS mode and multi-process credential storage need further validation. The seed script reuses three named demo resources and restores their target policy/rule; it does not delete unrelated resources. No claim of complete account coverage. Advanced scoring, interface polish, full RBAC, CSRF and deployment belong to later phases. Preserve the existing contract; changes after Phase 1 should be additive unless the team agrees otherwise.

## Test record

Fill in actual test results before submitting: integration test, three seed executions, valid and invalid connections, own/other-user details and PDF, legacy rows, clean clone, and supported scanner statuses. Record any failures or unverified features in the PR.

## Phase 2 additions (additive only, no renames)

Owner: Parth. Reviewed for schema compatibility by: _(Sarthak)_

- **Finding:** one new optional field `cis_control` (string, CIS AWS Foundations v1.5.0 control ID(s), e.g. `"1.10"` or `"5.2, 5.3"`; `""` when no control maps). `BaseScanner.run()` fills it from the rule catalogue, so scanners do not need to set it. Stored findings without it remain valid.
- **Rule catalogue:** `scanners/rules.py` is the single source for rule ID, severity, service, title, CIS ID and remediation. `RULES.md` is generated from it (`python -m scanners.rules > RULES.md`); a test fails if it is out of date. Every rule ID a scanner emits must be in the catalogue (also tested).
- **Finding identity (additive):** `fingerprint` (64-hex SHA-256 of account ID + scope region + rule ID + stable resource ID), `finding_uid` (`FIND-<RULE>-<12 hex>`, display form), `account_id`, `resource_id` (the AWS ID in a trailing `(...)` of `resource`, else `resource`). IAM and S3 use scope region `global`. See `scanners/identity.py`. Scan ID, time, severity and text are never part of identity. Scanners may set an explicit `resource_id`.
- **Structured remediation (additive):** `remediation_detail` = `{summary, steps[], verify[], references[], cis}` from `scanners/remediation.py` (one entry per catalogued rule, tested). `remediation` stays a plain string for existing consumers.
- **Lifecycle:** `lifecycle.py` keeps `findings` (one per fingerprint, status NEW/OPEN/RESOLVED/REOPENED), `finding_occurrences` (one per finding per scan, immutable) and `finding_events`. A finding is resolved only by a scanner of its service that returned `ok` with no errors, in the same account and scope region. API: `GET /api/findings[?status=]`, `/api/findings/summary`, `/api/findings/<finding_uid>`; `GET /api/scans/<id>` adds `lifecycle` per finding and `resolved_findings`. Paginate list calls with `scanners.base.collect()`: a truncated list would look like a complete scan.
- **Scanner helper:** `BaseScanner.add_finding(rule_id, resource, issue=None, impact="", remediation=None)` appends a finding using catalogue defaults. Writing the full dict, as Phase 1 scanners do, is still supported.
- **Registry:** now 9 scanners: S3, IAM, Security Groups, RDS, CloudTrail, EBS, KMS, Lambda, VPC.
- **Risk engine v2:** `calculate_risk(findings) -> (score, grade)` keeps its signature. All tunables (severity weights, diminishing-returns `DECAY`, per-rule `RULE_CAP`, per-rule overrides, grade thresholds) live in `risk_weights.py`. New helpers for Phase 3: `get_service_breakdown(findings)` → list of `{service, score, grade, findings, severity_counts, penalty}` (worst first) and `get_top_risks(findings, n=5)` → list of `{id, severity, service, issue, cis_control, count, penalty, resources}`. `grade_for(score)` and `get_severity_counts()` are also available.
- **Scan API:** `POST /api/scan` additionally returns `service_breakdown` and `top_risks` (computed from the findings; not stored separately in the DB).
- **Tests:** `pytest` runs the offline moto suite in `tests/` (install `requirements-dev.txt`). Root scripts `test_scanners.py` (live LocalStack) and `test_phase1_integration.py` are run directly with `python`.
- **Seed:** `seed.py` now creates a failing (`demo-*`, `open-db-sg`, `admin-user`) and a passing (`secure-*`) resource for each Phase 2 rule that LocalStack supports.

## Phase 5 additions (additive only, no renames)

- **Finding evidence:** every finding has an `evidence` dict holding the AWS configuration values that triggered the rule, e.g. SG-PORT-22 → `{"GroupId": "sg-…", "Direction": "inbound", "IpProtocol": "tcp", "FromPort": 22, "ToPort": 22, "CidrIp": "0.0.0.0/0", "Port": 22}`. Keys use the AWS API field name where one exists (so they match the `verify` CLI output in the remediation); derived values use snake_case (`age_days`, `max_age_days`). `null` means the setting is absent. Pass it with `add_finding(..., evidence={...})` or an `"evidence"` key in a full finding dict; `BaseScanner.run()` makes it JSON-safe (`clean_evidence`: datetimes become ISO strings) and defaults it to `{}`. Old stored findings lack it.
- **Lifecycle:** `finding_occurrences.evidence` now also stores the finding's evidence under `config`, so each scan keeps what was misconfigured at that time. No schema change.
- **UI / PDF:** the scan detail page, the finding history page and the PDF report show an Evidence block when one was recorded.
- **EC2 scanner:** new `EC2Scanner` (`name = "EC2"`, service `EC2`, regional). `EC2-001` IMDSv2 not enforced (`MetadataOptions.HttpTokens != "required"` while `HttpEndpoint` is not `disabled`), `EC2-002` instance has a public IPv4 address. Terminated and shutting-down instances are skipped; stopped instances are still checked. Registry now has 10 scanners.

### Phase 2 limitations

- Root-account checks (IAM-006/007) depend on what the emulator reports for `GetAccountSummary`; they cannot be seeded.
- RDS and CloudTrail are still skipped on LocalStack Community; their rules are covered by moto tests only.
- S3 MFA delete (S3-007) and RDS auto minor upgrade (RDS-005) are not persisted by moto; their passing/failing cases are tested with a stubbed response.
- Newer LocalStack versions apply default SSE-S3 like real AWS, so S3-004 may not fire on the demo bucket.
- The CIS IDs follow benchmark v1.5.0; re-check numbering if the team moves to v3.0.
