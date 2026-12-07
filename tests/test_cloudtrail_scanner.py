from scanners.cloudtrail_scanner import CloudTrailScanner
from tests.conftest import run, ids_for


def test_no_trails(aws):
    _, findings = run(CloudTrailScanner)
    assert [f["id"] for f in findings] == ["CT-001"]


def test_failing_trail(aws, client):
    client("s3").create_bucket(Bucket="trail-logs")
    client("cloudtrail").create_trail(Name="bad-trail", S3BucketName="trail-logs")
    _, findings = run(CloudTrailScanner)
    assert {"CT-002", "CT-003", "CT-004", "CT-005", "CT-006"} <= ids_for(findings, "bad-trail")


def test_passing_trail(aws, client):
    client("s3").create_bucket(Bucket="trail-logs")
    key = client("kms").create_key()["KeyMetadata"]["Arn"]
    group = client("logs")
    group.create_log_group(logGroupName="trail")
    group_arn = group.describe_log_groups()["logGroups"][0]["arn"]
    role = client("iam").create_role(RoleName="ct", AssumeRolePolicyDocument="{}")["Role"]["Arn"]
    ct = client("cloudtrail")
    ct.create_trail(Name="good-trail", S3BucketName="trail-logs", IsMultiRegionTrail=True,
                    EnableLogFileValidation=True, KmsKeyId=key,
                    CloudWatchLogsLogGroupArn=group_arn, CloudWatchLogsRoleArn=role)
    ct.start_logging(Name="good-trail")
    _, findings = run(CloudTrailScanner)
    assert ids_for(findings, "good-trail") == set()
