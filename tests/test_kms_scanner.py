from scanners.kms_scanner import KMSScanner
from tests.conftest import run, ids_for


def test_rotation_disabled(aws, client):
    kms = client("kms")
    key = kms.create_key()["KeyMetadata"]["KeyId"]
    kms.create_alias(AliasName="alias/bad-key", TargetKeyId=key)
    _, findings = run(KMSScanner)
    assert ids_for(findings, "alias/bad-key") == {"KMS-001"}
    assert findings[0]["cis_control"] == "3.8"


def test_rotation_enabled_and_ineligible_keys(aws, client):
    kms = client("kms")
    good = kms.create_key()["KeyMetadata"]["KeyId"]
    kms.enable_key_rotation(KeyId=good)
    # Asymmetric and disabled keys are out of scope for rotation.
    kms.create_key(KeySpec="RSA_2048", KeyUsage="SIGN_VERIFY")
    off = kms.create_key()["KeyMetadata"]["KeyId"]
    kms.disable_key(KeyId=off)
    _, findings = run(KMSScanner)
    assert findings == []
