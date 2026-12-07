import io
import zipfile

from scanners.lambda_scanner import LambdaScanner, is_public_statement
from tests.conftest import run, ids_for

TRUST = ('{"Version":"2012-10-17","Statement":[{"Effect":"Allow",'
         '"Principal":{"Service":"lambda.amazonaws.com"},"Action":"sts:AssumeRole"}]}')


def code_zip():
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        z.writestr("index.py", "def handler(e, c):\n    return 'ok'\n")
    return buf.getvalue()


def make_function(client, name, runtime):
    role = client("iam").create_role(RoleName=f"{name}-role",
                                     AssumeRolePolicyDocument=TRUST)["Role"]["Arn"]
    client("lambda").create_function(FunctionName=name, Runtime=runtime, Role=role,
                                     Handler="index.handler", Code={"ZipFile": code_zip()})


def test_failing_function(aws, client):
    make_function(client, "bad-fn", "python3.8")
    lam = client("lambda")
    lam.create_function_url_config(FunctionName="bad-fn", AuthType="NONE")
    lam.add_permission(FunctionName="bad-fn", StatementId="public", Principal="*",
                       Action="lambda:InvokeFunction")
    _, findings = run(LambdaScanner)
    assert ids_for(findings, "bad-fn") == {"LAMBDA-001", "LAMBDA-002", "LAMBDA-003"}


def test_passing_function(aws, client):
    make_function(client, "good-fn", "python3.12")
    lam = client("lambda")
    lam.create_function_url_config(FunctionName="good-fn", AuthType="AWS_IAM")
    lam.add_permission(FunctionName="good-fn", StatementId="s3", Principal="s3.amazonaws.com",
                       Action="lambda:InvokeFunction",
                       SourceArn="arn:aws:s3:::some-bucket")
    _, findings = run(LambdaScanner)
    assert findings == []


def test_public_statement_rules():
    assert is_public_statement({"Effect": "Allow", "Principal": "*"})
    assert is_public_statement({"Effect": "Allow", "Principal": {"AWS": ["*"]}})
    assert not is_public_statement({"Effect": "Allow", "Principal": "*",
                                    "Condition": {"ArnLike": {"AWS:SourceArn": "x"}}})
    assert not is_public_statement({"Effect": "Allow",
                                    "Principal": {"Service": "s3.amazonaws.com"}})
