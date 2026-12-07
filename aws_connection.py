"""
aws_connection.py — AWS/LocalStack connection management.

This module:
  1. Stores the AWS connection settings (endpoint, keys, region, mode)
  2. Validates the connection by calling list_buckets()
  3. Creates boto3 clients for each AWS service the scanners need
"""

import boto3
from botocore.exceptions import ClientError, EndpointConnectionError, NoCredentialsError


# Global variable to store the current AWS connection settings.
_aws_config = {
    'mode': 'localstack',
    'endpoint_url': 'http://localhost:4566',   # LocalStack default
    'aws_access_key': 'test',                  # LocalStack default
    'aws_secret_key': 'test',                  # LocalStack default
    'region': 'us-east-1'
}


def set_aws_config(mode='localstack', aws_access_key='test', aws_secret_key='test', region='us-east-1', endpoint_url='http://localhost:4566'):
    """
    Save the AWS connection settings entered by the user.
    """
    global _aws_config

    clean_endpoint = endpoint_url.rstrip('/') if endpoint_url else None
    if mode == 'aws':
        clean_endpoint = None

    _aws_config = {
        'mode': mode,
        'aws_access_key': aws_access_key,
        'aws_secret_key': aws_secret_key,
        'region': region,
        'endpoint_url': clean_endpoint
    }


def get_aws_config():
    """Return the current AWS connection settings."""
    return _aws_config.copy()


def get_boto3_client(service_name):
    """
    Create a boto3 client for the given AWS service (e.g. 's3', 'iam', 'ec2').
    Uses the connection settings from set_aws_config().
    """
    kwargs = {
        'service_name': service_name,
        'aws_access_key_id': _aws_config.get('aws_access_key', 'test'),
        'aws_secret_access_key': _aws_config.get('aws_secret_key', 'test'),
        'region_name': _aws_config.get('region', 'us-east-1')
    }

    # Only include endpoint_url if operating in localstack mode
    if _aws_config.get('mode') == 'localstack' and _aws_config.get('endpoint_url'):
        kwargs['endpoint_url'] = _aws_config['endpoint_url']

    return boto3.client(**kwargs)


def validate_connection():
    """
    Test the AWS connection by calling S3's list_buckets().
    Returns (True, "Connected successfully") or (False, "error message").
    """
    try:
        s3 = get_boto3_client('s3')
        s3.list_buckets()
        return True, "Connected successfully to AWS/LocalStack!"
    except EndpointConnectionError:
        return False, "Cannot reach the endpoint. Is LocalStack running at the specified URL?"
    except NoCredentialsError:
        return False, "Invalid credentials. Check your access key and secret key."
    except ClientError as e:
        return False, f"AWS error: {e.response['Error']['Message']}"
    except Exception as e:
        return False, f"Connection failed: {str(e)}"
