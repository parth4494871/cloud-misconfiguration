
import json

from botocore.exceptions import ClientError

from aws_connection import get_boto3_client
from scanners.base import BaseScanner


# Runtimes past AWS end-of-support (deprecation dates published by AWS).

DEPRECATED_RUNTIMES = {
    "python2.7", "python3.6", "python3.7", "python3.8",
    "nodejs", "nodejs4.3", "nodejs4.3-edge", "nodejs6.10", "nodejs8.10",
    "nodejs10.x", "nodejs12.x", "nodejs14.x", "nodejs16.x", "nodejs18.x",
    "java8", "go1.x", "ruby2.5", "ruby2.7", "ruby3.2",
    "dotnetcore1.0", "dotnetcore2.0", "dotnetcore2.1", "dotnetcore3.1",
    "dotnet6", "dotnet7", "provided",
}


class LambdaScanner(BaseScanner):

    name = "Lambda"
    aws_service = "lambda"

    def scan(self):

        client = get_boto3_client("lambda")

        for page in client.get_paginator("list_functions").paginate():

            for function in page.get("Functions", []):

                name = function["FunctionName"]


                # CHECK 3: Deprecated runtime

                runtime = function.get("Runtime")

                if runtime in DEPRECATED_RUNTIMES:

                    self.add_finding(
                        "LAMBDA-003", name,
                        issue=f"Function uses deprecated runtime {runtime}",
                        impact=(
                            "The runtime no longer receives "
                            "security patches."
                        ),
                        evidence={"Runtime": runtime}
                    )


                # CHECK 1: Unauthenticated function URL

                try:

                    url = client.get_function_url_config(
                        FunctionName=name
                    )

                    if url.get("AuthType") == "NONE":

                        self.add_finding(
                            "LAMBDA-001", name,
                            impact=(
                                "Anyone on the internet can invoke "
                                "the function at "
                                f"{url.get('FunctionUrl', 'its URL')}."
                            ),
                            evidence={
                                "AuthType": "NONE",
                                "FunctionUrl": url.get("FunctionUrl"),
                            }
                        )

                except ClientError as error:

                    if error.response.get("Error", {}).get(
                        "Code"
                    ) != "ResourceNotFoundException":

                        self.record_error(error)

                except Exception as error:

                    self.record_error(error)


                # CHECK 2: Public resource policy

                try:

                    policy = json.loads(
                        client.get_policy(FunctionName=name)["Policy"]
                    )

                    public = [
                        s for s in policy.get("Statement", [])
                        if is_public_statement(s)
                    ]

                    if public:

                        self.add_finding(
                            "LAMBDA-002", name,
                            impact=(
                                "Any principal can invoke or "
                                "manage the function."
                            ),
                            evidence={"Statements": [
                                {k: s.get(k) for k in (
                                    "Sid", "Effect", "Principal", "Action")}
                                for s in public
                            ]}
                        )

                except ClientError as error:

                    if error.response.get("Error", {}).get(
                        "Code"
                    ) != "ResourceNotFoundException":

                        self.record_error(error)

                except Exception as error:

                    self.record_error(error)


def is_public_statement(statement):
    """Allow + Principal '*' with no Condition narrowing the caller."""

    if statement.get("Effect") != "Allow" or statement.get("Condition"):

        return False

    principal = statement.get("Principal")

    if principal == "*":

        return True

    if isinstance(principal, dict):

        aws = principal.get("AWS")

        return aws == "*" or (isinstance(aws, list) and "*" in aws)

    return False
