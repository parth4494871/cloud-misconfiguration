"""Demo resources for localhost LocalStack ONLY. Never use real AWS."""
import json
import boto3
from botocore.config import Config
from botocore.exceptions import ClientError

CREDS = dict(endpoint_url='http://localhost:4566', aws_access_key_id='test',
             aws_secret_access_key='test', region_name='us-east-1',
             config=Config(connect_timeout=5, read_timeout=15, retries={'max_attempts': 1}))


def code(error):
    return error.response.get('Error', {}).get('Code', 'Unknown')


def seed_s3():
    client = boto3.client('s3', **CREDS)
    name = 'demo-public-bucket'
    existing = {b['Name'] for b in client.list_buckets().get('Buckets', [])}
    if name not in existing:
        client.create_bucket(Bucket=name)
        print('S3 bucket created')
    else:
        print('S3 bucket reused')
    client.delete_public_access_block(Bucket=name)
    client.put_bucket_policy(Bucket=name, Policy=json.dumps({
        'Version': '2012-10-17', 'Statement': [{'Effect': 'Allow', 'Principal': '*',
        'Action': 's3:GetObject', 'Resource': f'arn:aws:s3:::{name}/*'}]}))
    print('S3 demo configuration ready')


def seed_iam():
    client = boto3.client('iam', **CREDS)
    name = 'admin-user'
    try:
        client.get_user(UserName=name)
        print('IAM user reused')
    except ClientError as error:
        if code(error) != 'NoSuchEntity':
            raise
        client.create_user(UserName=name)
        print('IAM user created')
    client.attach_user_policy(UserName=name, PolicyArn='arn:aws:iam::aws:policy/AdministratorAccess')
    print('IAM demo configuration ready')


def seed_ec2():
    client = boto3.client('ec2', **CREDS)
    name = 'open-ssh-sg'
    vpcs = client.describe_vpcs(Filters=[{'Name': 'isDefault', 'Values': ['true']}]).get('Vpcs', [])
    if not vpcs:
        raise RuntimeError('Default demo VPC not found')
    vpc = vpcs[0]['VpcId']
    groups = client.describe_security_groups(Filters=[{'Name': 'group-name', 'Values': [name]},
            {'Name': 'vpc-id', 'Values': [vpc]}]).get('SecurityGroups', [])
    if groups:
        group_id = groups[0]['GroupId']
        print('Security group reused')
    else:
        group_id = client.create_security_group(GroupName=name, Description='LocalStack demo SSH', VpcId=vpc)['GroupId']
        print('Security group created')
    try:
        client.authorize_security_group_ingress(GroupId=group_id, IpPermissions=[{
            'IpProtocol': 'tcp', 'FromPort': 22, 'ToPort': 22, 'IpRanges': [{'CidrIp': '0.0.0.0/0'}]}])
    except ClientError as error:
        if code(error) != 'InvalidPermission.Duplicate':
            raise
        print('Demo ingress rule already exists')
    print('Security group demo configuration ready')


def main():
    failed = []
    for fn in (seed_s3, seed_iam, seed_ec2):
        try:
            fn()
        except ClientError as error:
            print(fn.__name__, 'failed:', code(error))
            failed.append(fn.__name__)
        except Exception as error:
            print(fn.__name__, 'failed:', type(error).__name__, str(error))
            failed.append(fn.__name__)
    if failed:
        print('Failed:', ', '.join(failed))
        return 1
    print('LocalStack seeding complete!')
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
