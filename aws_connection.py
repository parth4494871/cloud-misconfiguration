
from dataclasses import dataclass, asdict
from typing import Optional
from urllib.parse import urlsplit
from threading import Lock
import re

import boto3
from botocore.config import Config
from botocore.exceptions import (
    ClientError,
    EndpointConnectionError,
    NoCredentialsError,
    BotoCoreError
)
from flask import g, has_app_context


@dataclass(frozen=True)
class AWSConfig:
    mode: str = "localstack"
    aws_access_key: str = "test"
    aws_secret_key: str = "test"
    region: str = "us-east-1"
    endpoint_url: Optional[str] = "http://localhost:4566"


_user_configs = {}
_config_lock = Lock()


def _user_id():
    if has_app_context():
        user = getattr(g, "user", None)
        if user:
            return user["id"]
    return None


def build_aws_config(
    mode, aws_access_key, aws_secret_key,
    region, endpoint_url
):
    mode = mode.strip().lower()
    aws_access_key = aws_access_key.strip()
    aws_secret_key = aws_secret_key.strip()
    region = region.strip()

    if mode not in ("localstack", "aws"):
        raise ValueError("Invalid connection mode.")

    if not re.fullmatch(
        r"[a-z]{2}(?:-[a-z]+)+-\d+", region
    ):
        raise ValueError("Enter a valid AWS region.")

    if mode == "localstack":
        endpoint_url = (
            endpoint_url or "http://localhost:4566"
        ).strip().rstrip("/")

        endpoint = urlsplit(endpoint_url)

        if (
            endpoint.scheme != "http"
            or endpoint.netloc not in (
                "localhost:4566",
                "127.0.0.1:4566"
            )
            or endpoint.path
            or endpoint.query
            or endpoint.fragment
        ):
            raise ValueError(
                "Use the local endpoint on port 4566."
            )

        aws_access_key = aws_access_key or "test"
        aws_secret_key = aws_secret_key or "test"

    else:
        if not aws_access_key or not aws_secret_key:
            raise ValueError("AWS credentials are required.")

        endpoint_url = None

    return AWSConfig(
        mode=mode,
        aws_access_key=aws_access_key,
        aws_secret_key=aws_secret_key,
        region=region,
        endpoint_url=endpoint_url
    )


def set_aws_config(
    mode, aws_access_key, aws_secret_key,
    region, endpoint_url
):
    config = build_aws_config(
        mode, aws_access_key, aws_secret_key,
        region, endpoint_url
    )

    user_id = _user_id()

    if user_id is None:
        raise RuntimeError("Login required.")

    with _config_lock:
        _user_configs[user_id] = config


def get_aws_config():
    with _config_lock:
        config = _user_configs.get(
            _user_id(), AWSConfig()
        )

    return asdict(config)


def clear_aws_config(user_id):
    with _config_lock:
        _user_configs.pop(user_id, None)


def get_boto3_client(service_name, config=None):
    if config is None:
        config = AWSConfig(**get_aws_config())

    return boto3.client(
        service_name,
        endpoint_url=config.endpoint_url,
        aws_access_key_id=config.aws_access_key,
        aws_secret_access_key=config.aws_secret_key,
        region_name=config.region,
        config=Config(
            connect_timeout=5,
            read_timeout=10,
            retries={"max_attempts": 1}
        )
    )


def get_account_id(config=None):
    """AWS account ID of the active credentials, or None if unavailable.

    Used to scope finding identity. LocalStack answers with its own
    account ID (000000000000 by default). Read-only call.
    """
    try:
        identity = get_boto3_client("sts", config).get_caller_identity()
        account = str(identity.get("Account") or "").strip()
        return account or None
    except Exception:
        return None


def validate_connection(config=None):
    try:
        s3 = get_boto3_client("s3", config)
        s3.list_buckets()

        return True, "Connection successful!"

    except EndpointConnectionError:
        return False, "Cannot reach LocalStack or AWS."

    except NoCredentialsError:
        return False, "AWS credentials are missing."

    except ClientError as error:
        code = error.response.get(
            "Error", {}
        ).get("Code", "Unknown")

        return False, f"AWS rejected the request: {code}"

    except BotoCoreError:
        return False, "AWS connection failed."

    except Exception:
        return False, "Unexpected connection error."
