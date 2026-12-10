
import json
from datetime import datetime, timezone
from urllib.parse import unquote

from botocore.exceptions import ClientError

from aws_connection import get_boto3_client
from scanners.base import BaseScanner, collect


class IAMScanner(BaseScanner):

    name = "IAM"
    aws_service = "iam"

    def scan(self):

        iam = get_boto3_client("iam")

        self.check_password_policy(iam)
        self.check_root_account(iam)
        self.check_inline_policies(iam)

        users = collect(iam, "list_users", "Users")

        for user in users:

            username = user["UserName"]


            # CHECK 1: Missing MFA

            try:

                devices = collect(
                    iam, "list_mfa_devices", "MFADevices",
                    UserName=username
                )

                if not devices:

                    self.findings.append({

                        "id": "IAM-001",
                        "severity": "HIGH",
                        "service": "IAM",
                        "issue": "User has no MFA enabled",
                        "resource": username,
                        "impact": (
                            "Account access is less secure "
                            "without a second authentication factor."
                        ),
                        "remediation": (
                            "Enable multi-factor authentication "
                            "for this IAM user."
                        ),
                        "evidence": {
                            "UserName": username,
                            "MFADevices": 0,
                            "PasswordLastUsed": user.get("PasswordLastUsed"),
                        }
                    })

            except Exception as error:

                self.record_error(error)


            # CHECK 2: Old Access Keys

            try:

                keys = {"AccessKeyMetadata": collect(
                    iam, "list_access_keys", "AccessKeyMetadata",
                    UserName=username
                )}

                for key in keys.get(
                    "AccessKeyMetadata", []
                ):

                    created = key.get("CreateDate")

                    if created:

                        if created.tzinfo is None:

                            created = created.replace(
                                tzinfo=timezone.utc
                            )

                        age_days = (
                            datetime.now(timezone.utc)
                            - created
                        ).days

                        if age_days > 90:

                            self.findings.append({

                                "id": "IAM-002",
                                "severity": "MEDIUM",
                                "service": "IAM",
                                "issue": (
                                    f"Access key is "
                                    f"{age_days} days old"
                                ),
                                "resource": (
                                    f"{username} "
                                    f"(Key: {key['AccessKeyId']})"
                                ),
                                "impact": (
                                    "Long-lived access keys "
                                    "increase exposure risk."
                                ),
                                "remediation": (
                                    "Rotate the access key "
                                    "and retire the old key."
                                ),
                                "evidence": {
                                    "AccessKeyId": key["AccessKeyId"],
                                    "Status": key.get("Status"),
                                    "CreateDate": created,
                                    "age_days": age_days,
                                    "max_age_days": 90,
                                }
                            })

            except Exception as error:

                self.record_error(error)


            # CHECK 3: Administrator Access

            try:

                policies = {"AttachedPolicies": collect(
                    iam, "list_attached_user_policies",
                    "AttachedPolicies", UserName=username
                )}

                for policy in policies.get(
                    "AttachedPolicies", []
                ):

                    if (
                        policy["PolicyName"]
                        == "AdministratorAccess"
                    ):

                        self.findings.append({

                            "id": "IAM-003",
                            "severity": "CRITICAL",
                            "service": "IAM",
                            "issue": (
                                "User has AdministratorAccess "
                                "policy"
                            ),
                            "resource": username,
                            "impact": (
                                "The user has broad "
                                "administrative permissions."
                            ),
                            "remediation": (
                                "Replace administrator access "
                                "with least-privilege permissions "
                                "where appropriate."
                            ),
                            "evidence": {
                                "UserName": username,
                                "PolicyName": policy["PolicyName"],
                                "PolicyArn": policy.get("PolicyArn"),
                                "attachment": "attached directly to user",
                            }
                        })

            except Exception as error:

                self.record_error(error)


            # CHECK 8: Unused credentials (45+ days, CIS 1.12)

            try:

                self.check_unused_credentials(iam, user)

            except Exception as error:

                self.record_error(error)


    # CHECK 4 / 5: Password policy

    def check_password_policy(self, iam):

        try:

            policy = iam.get_account_password_policy()[
                "PasswordPolicy"
            ]

        except ClientError as error:

            if _code(error) == "NoSuchEntity":

                self.add_finding(
                    "IAM-004", "Account password policy",
                    impact=(
                        "Users can set short, guessable "
                        "or reused passwords."
                    ),
                    evidence={
                        "PasswordPolicy": None,
                        "GetAccountPasswordPolicy": "NoSuchEntity",
                    }
                )

            else:

                self.record_error(error)

            return

        except Exception as error:

            self.record_error(error)
            return

        problems = []

        length = policy.get("MinimumPasswordLength", 0)

        if length < MIN_PASSWORD_LENGTH:

            problems.append(f"min length {length} < {MIN_PASSWORD_LENGTH}")

        reuse = policy.get("PasswordReusePrevention", 0)

        if reuse < PASSWORD_REUSE_PREVENTION:

            problems.append(
                f"reuse prevention {reuse} < {PASSWORD_REUSE_PREVENTION}"
            )

        for key, label in (
            ("RequireUppercaseCharacters", "uppercase"),
            ("RequireLowercaseCharacters", "lowercase"),
            ("RequireNumbers", "numbers"),
            ("RequireSymbols", "symbols"),
        ):

            if not policy.get(key, False):

                problems.append(f"{label} not required")

        if problems:

            self.add_finding(
                "IAM-005", "Account password policy",
                issue="Password policy is weak: " + "; ".join(problems),
                impact="Passwords are easier to guess or brute force.",
                evidence={
                    "MinimumPasswordLength": length,
                    "required_MinimumPasswordLength": MIN_PASSWORD_LENGTH,
                    "PasswordReusePrevention": reuse,
                    "required_PasswordReusePrevention": PASSWORD_REUSE_PREVENTION,
                    **{key: bool(policy.get(key, False)) for key in (
                        "RequireUppercaseCharacters",
                        "RequireLowercaseCharacters",
                        "RequireNumbers",
                        "RequireSymbols",
                    )},
                }
            )


    # CHECK 6 / 7: Root account keys and MFA

    def check_root_account(self, iam):

        try:

            summary = iam.get_account_summary()["SummaryMap"]

        except Exception as error:

            self.record_error(error)
            return

        if summary.get("AccountAccessKeysPresent", 0):

            self.add_finding(
                "IAM-006", "root",
                impact=(
                    "A leaked root key gives unrestricted, "
                    "unrevocable control of the account."
                ),
                evidence={
                    "AccountAccessKeysPresent":
                        summary.get("AccountAccessKeysPresent")
                }
            )

        if not summary.get("AccountMFAEnabled", 0):

            self.add_finding(
                "IAM-007", "root",
                impact=(
                    "The most privileged identity is protected "
                    "by a password only."
                ),
                evidence={
                    "AccountMFAEnabled": summary.get("AccountMFAEnabled", 0)
                }
            )


    # CHECK 8: Unused credentials

    def check_unused_credentials(self, iam, user):

        username = user["UserName"]
        now = datetime.now(timezone.utc)

        def days_since(moment):

            if moment.tzinfo is None:

                moment = moment.replace(tzinfo=timezone.utc)

            return (now - moment).days

        stale = []
        stale_evidence = []

        # Console password

        password_used = user.get("PasswordLastUsed")

        if password_used and days_since(password_used) >= UNUSED_DAYS:

            stale.append(
                f"password unused {days_since(password_used)} days"
            )

            stale_evidence.append({
                "credential": "console password",
                "PasswordLastUsed": password_used,
                "days_unused": days_since(password_used),
            })

        # Active access keys

        keys = collect(iam, "list_access_keys", "AccessKeyMetadata",
                       UserName=username)

        for key in keys:

            if key.get("Status") != "Active":

                continue

            last = iam.get_access_key_last_used(
                AccessKeyId=key["AccessKeyId"]
            ).get("AccessKeyLastUsed", {}).get("LastUsedDate")

            reference = last or key.get("CreateDate")

            if reference and days_since(reference) >= UNUSED_DAYS:

                state = "unused" if last else "never used"

                stale.append(
                    f"key {key['AccessKeyId']} {state} "
                    f"{days_since(reference)} days"
                )

                stale_evidence.append({
                    "credential": f"access key {key['AccessKeyId']}",
                    "LastUsedDate": last,
                    "CreateDate": key.get("CreateDate"),
                    "days_unused": days_since(reference),
                })

        if stale:

            self.add_finding(
                "IAM-008", username,
                issue="Credentials unused for 45+ days: " + "; ".join(stale),
                impact=(
                    "Forgotten credentials can be abused "
                    "without anyone noticing."
                ),
                evidence={
                    "unused_threshold_days": UNUSED_DAYS,
                    "credentials": stale_evidence,
                }
            )


    # CHECK 9: Inline policies with *:* (users, groups, roles)

    def check_inline_policies(self, iam):

        entities = (
            ("user", "list_users", "Users", "UserName",
             "list_user_policies", "get_user_policy"),
            ("group", "list_groups", "Groups", "GroupName",
             "list_group_policies", "get_group_policy"),
            ("role", "list_roles", "Roles", "RoleName",
             "list_role_policies", "get_role_policy"),
        )

        for kind, lister, key, name_key, list_pol, get_pol in entities:

            try:

                items = collect(iam, lister, key)

            except Exception as error:

                self.record_error(error)
                continue

            for item in items:

                name = item[name_key]

                try:

                    policy_names = getattr(iam, list_pol)(
                        **{name_key: name}
                    ).get("PolicyNames", [])

                    for policy_name in policy_names:

                        document = getattr(iam, get_pol)(
                            **{name_key: name, "PolicyName": policy_name}
                        )["PolicyDocument"]

                        statement = full_wildcard_statement(document)

                        if statement is not None:

                            self.add_finding(
                                "IAM-009",
                                f"{kind}/{name} (policy: {policy_name})",
                                impact=(
                                    "The identity can perform every "
                                    "action on every resource."
                                ),
                                evidence={
                                    "entity": f"{kind}/{name}",
                                    "PolicyName": policy_name,
                                    "Sid": statement.get("Sid"),
                                    "Effect": statement.get("Effect"),
                                    "Action": statement.get("Action"),
                                    "Resource": statement.get("Resource"),
                                }
                            )

                except Exception as error:

                    self.record_error(error)


MIN_PASSWORD_LENGTH = 14
PASSWORD_REUSE_PREVENTION = 24
UNUSED_DAYS = 45


def _code(error):

    return error.response.get("Error", {}).get("Code", "")


def _as_list(value):

    return value if isinstance(value, list) else [value]


def full_wildcard_statement(document):
    """The first Allow statement granting Action '*' on Resource '*', or None."""

    if isinstance(document, str):

        document = json.loads(unquote(document))

    for statement in _as_list(document.get("Statement", [])):

        if statement.get("Effect") != "Allow":

            continue

        actions = _as_list(statement.get("Action", []))
        resources = _as_list(statement.get("Resource", []))

        if (
            any(a in ("*", "*:*") for a in actions)
            and "*" in resources
        ):

            return statement

    return None


def has_full_wildcard(document):
    """True if any Allow statement grants Action '*' on Resource '*'."""

    return full_wildcard_statement(document) is not None


# Compatibility with existing app.py

def scan_iam():

    return IAMScanner().run()["findings"]
