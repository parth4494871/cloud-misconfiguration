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
