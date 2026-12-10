"""
Stable finding identity.

A finding's identity is the tuple (account, scope region, rule, resource).
Scan ID, timestamps, severity and description are deliberately excluded so
the same misconfiguration on the same resource keeps one identity across
scans.

- fingerprint: full 64-char SHA-256 hex digest, the database key.
- finding_uid: human-readable display ID, FIND-<RULE>-<first 12 hex chars>
  (48 bits). Same format as before, longer digest, account-scoped.

Global services (IAM, S3) are not tied to the configured region: their API
calls return the whole account, so they use the scope region "global".
Otherwise switching the configured region would duplicate their findings.
"""
import hashlib
import re

GLOBAL_SERVICES = frozenset({"IAM", "S3"})
GLOBAL_REGION = "global"
UNKNOWN_ACCOUNT = "unknown"
UNKNOWN_RESOURCE = "__unknown__"
UID_HEX_LEN = 12


def scope_region(service, region):
    """Region used for identity and resolution boundaries."""
    if service in GLOBAL_SERVICES:
        return GLOBAL_REGION
    return (region or "").strip() or GLOBAL_REGION


_TRAILING_ID = re.compile(r"\(([^()]+)\)\s*$")


def resource_id(resource):
    """Stable AWS identifier for a finding's resource label.

    Scanners label resources as "<display name> (<aws id>)" when a Name
    tag or alias exists, e.g. "web (sg-0abc)" or "alias/app (key-id)".
    Tags and aliases can be renamed, so identity uses the ID in the
    trailing parentheses. Plain labels (bucket names, usernames, DB
    identifiers, function names) are already unique per account/region.
    """
    text = "" if resource is None else str(resource).strip()
    if not text:
        return UNKNOWN_RESOURCE
    match = _TRAILING_ID.search(text)
    if match and match.group(1).strip():
        return match.group(1).strip()
    return text


def fingerprint(account_id, service, region, rule_id, resource):
    parts = (
        (account_id or UNKNOWN_ACCOUNT).strip() or UNKNOWN_ACCOUNT,
        scope_region(service, region),
        str(rule_id).strip(),
        resource_id(resource),
    )
    # A separator that cannot appear in AWS IDs prevents ambiguous joins.
    return hashlib.sha256("\x1f".join(parts).encode("utf-8")).hexdigest()


def finding_uid(rule_id, digest):
    return f"FIND-{rule_id}-{digest[:UID_HEX_LEN].upper()}"
