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


# ---------------------------------------------------------------- Phase 2
# Every Phase 2 rule gets a failing (bad-*/demo-*) and a passing (secure-*)
# resource where LocalStack supports it. All steps are idempotent.

def ignore(error_codes, fn, *args, **kwargs):
    """Call fn; swallow ClientErrors whose code is in error_codes."""
    try:
        return fn(*args, **kwargs)
    except ClientError as error:
        if code(error) not in error_codes:
            raise
        return None


def seed_s3_phase2():
    client = boto3.client('s3', **CREDS)
    existing = {b['Name'] for b in client.list_buckets().get('Buckets', [])}
    for name in ('demo-log-bucket', 'secure-bucket'):
        if name not in existing:
            client.create_bucket(Bucket=name)
    client.put_bucket_acl(Bucket='demo-log-bucket', ACL='log-delivery-write')
    # Passing: versioned, encrypted, Block Public Access, logged.
    client.put_bucket_versioning(Bucket='secure-bucket',
                                 VersioningConfiguration={'Status': 'Enabled'})
    client.put_bucket_encryption(Bucket='secure-bucket', ServerSideEncryptionConfiguration={
        'Rules': [{'ApplyServerSideEncryptionByDefault': {'SSEAlgorithm': 'AES256'}}]})
    client.put_public_access_block(Bucket='secure-bucket', PublicAccessBlockConfiguration={
        'BlockPublicAcls': True, 'IgnorePublicAcls': True,
        'BlockPublicPolicy': True, 'RestrictPublicBuckets': True})
    client.put_bucket_logging(Bucket='secure-bucket', BucketLoggingStatus={
        'LoggingEnabled': {'TargetBucket': 'demo-log-bucket', 'TargetPrefix': 'secure/'}})
    # Failing: demo-public-bucket has no encryption config, BPA or logging.
    ignore({'ServerSideEncryptionConfigurationNotFoundError'},
           client.delete_bucket_encryption, Bucket='demo-public-bucket')
    print('S3 Phase 2 demo configuration ready')


def seed_iam_phase2():
    client = boto3.client('iam', **CREDS)
    # Failing: weak password policy (IAM-005), *:* inline policy (IAM-009).
    client.update_account_password_policy(MinimumPasswordLength=8)
    client.put_user_policy(UserName='admin-user', PolicyName='demo-full-access',
                           PolicyDocument=json.dumps({'Version': '2012-10-17', 'Statement': [
                               {'Effect': 'Allow', 'Action': '*', 'Resource': '*'}]}))
    # Passing: secure-user with MFA and a narrow inline policy.
    ignore({'EntityAlreadyExists'}, client.create_user, UserName='secure-user')
    client.put_user_policy(UserName='secure-user', PolicyName='read-secure-bucket',
                           PolicyDocument=json.dumps({'Version': '2012-10-17', 'Statement': [
                               {'Effect': 'Allow', 'Action': 's3:GetObject',
                                'Resource': 'arn:aws:s3:::secure-bucket/*'}]}))
    if not client.list_mfa_devices(UserName='secure-user')['MFADevices']:
        devices = client.list_virtual_mfa_devices()['VirtualMFADevices']
        serial = next((d['SerialNumber'] for d in devices
                       if d['SerialNumber'].endswith('/secure-user')), None)
        if serial is None:
            serial = client.create_virtual_mfa_device(
                VirtualMFADeviceName='secure-user')['VirtualMFADevice']['SerialNumber']
        client.enable_mfa_device(UserName='secure-user', SerialNumber=serial,
                                 AuthenticationCode1='123456', AuthenticationCode2='654321')
    print('IAM Phase 2 demo configuration ready (root checks depend on LocalStack)')


def _default_vpc_and_subnet(client):
    vpcs = client.describe_vpcs(Filters=[{'Name': 'isDefault', 'Values': ['true']}])['Vpcs']
    if not vpcs:
        raise RuntimeError('Default demo VPC not found')
    vpc = vpcs[0]['VpcId']
    subnet = client.describe_subnets(Filters=[{'Name': 'vpc-id', 'Values': [vpc]}])['Subnets'][0]
    return vpc, subnet['SubnetId']


def _security_group(client, name, vpc):
    groups = client.describe_security_groups(Filters=[
        {'Name': 'group-name', 'Values': [name]},
        {'Name': 'vpc-id', 'Values': [vpc]}])['SecurityGroups']
    if groups:
        return groups[0]['GroupId']
    return client.create_security_group(GroupName=name, Description=f'Demo {name}',
                                        VpcId=vpc)['GroupId']


def _ingress(client, group_id, permissions):
    ignore({'InvalidPermission.Duplicate'}, client.authorize_security_group_ingress,
           GroupId=group_id, IpPermissions=permissions)


def _tagged(items, name):
    return next((i for i in items if {'Key': 'Name', 'Value': name} in i.get('Tags', [])), None)


def seed_ec2_phase2():
    client = boto3.client('ec2', **CREDS)
    vpc, subnet = _default_vpc_and_subnet(client)
    # Failing: Redis on ::/0 (SG-PORT-6379), wide range (SG-003), unused (SG-002).
    bad = _security_group(client, 'open-db-sg', vpc)
    _ingress(client, bad, [
        {'IpProtocol': 'tcp', 'FromPort': 6379, 'ToPort': 6379,
         'Ipv6Ranges': [{'CidrIpv6': '::/0'}]},
        {'IpProtocol': 'tcp', 'FromPort': 1000, 'ToPort': 2000,
         'IpRanges': [{'CidrIp': '0.0.0.0/0'}]}])
    # Passing: HTTPS only, attached to an ENI. (The ENI also makes the
    # default VPC "in use" = VPC-001 failing case.)
    good = _security_group(client, 'secure-web-sg', vpc)
    _ingress(client, good, [{'IpProtocol': 'tcp', 'FromPort': 443, 'ToPort': 443,
                             'IpRanges': [{'CidrIp': '0.0.0.0/0'}]}])
    enis = client.describe_network_interfaces(Filters=[
        {'Name': 'group-id', 'Values': [good]}])['NetworkInterfaces']
    if not enis:
        client.create_network_interface(SubnetId=subnet, Groups=[good],
                                        Description='secure-web-eni')
    print('Security group Phase 2 demo configuration ready')


def seed_ebs():
    client = boto3.client('ec2', **CREDS)
    az = client.describe_availability_zones()['AvailabilityZones'][0]['ZoneName']
    volumes = client.describe_volumes()['Volumes']
    ids = {}
    for name, encrypted in (('demo-unencrypted-volume', False), ('secure-volume', True)):
        found = _tagged(volumes, name)
        ids[name] = found['VolumeId'] if found else client.create_volume(
            AvailabilityZone=az, Size=1, Encrypted=encrypted, TagSpecifications=[{
                'ResourceType': 'volume', 'Tags': [{'Key': 'Name', 'Value': name}]}])['VolumeId']
    snapshots = client.describe_snapshots(OwnerIds=['self'])['Snapshots']
    for name, volume, public in (('demo-public-snapshot', 'demo-unencrypted-volume', True),
                                 ('secure-snapshot', 'secure-volume', False)):
        found = _tagged(snapshots, name)
        snap = found['SnapshotId'] if found else client.create_snapshot(
            VolumeId=ids[volume], TagSpecifications=[{
                'ResourceType': 'snapshot', 'Tags': [{'Key': 'Name', 'Value': name}]}])['SnapshotId']
        if public:
            client.modify_snapshot_attribute(SnapshotId=snap, Attribute='createVolumePermission',
                                              OperationType='add', GroupNames=['all'])
    # EBS-004 failing case: encryption by default left off in the demo region.
    print('EBS demo configuration ready')


def seed_kms():
    client = boto3.client('kms', **CREDS)
    aliases = {a['AliasName']: a.get('TargetKeyId') for a in client.list_aliases()['Aliases']}
    for alias, rotate in (('alias/demo-no-rotation', False), ('alias/secure-rotated', True)):
        key = aliases.get(alias)
        if not key:
            key = client.create_key(Description=alias)['KeyMetadata']['KeyId']
            client.create_alias(AliasName=alias, TargetKeyId=key)
        if rotate:
            client.enable_key_rotation(KeyId=key)
        else:
            client.disable_key_rotation(KeyId=key)
    print('KMS demo configuration ready')


def _lambda_zip():
    import io
    import zipfile
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, 'w') as archive:
        archive.writestr('index.py', "def handler(event, context):\n    return 'ok'\n")
    return buffer.getvalue()


def seed_lambda():
    iam = boto3.client('iam', **CREDS)
    role = ignore({'NoSuchEntity'}, iam.get_role, RoleName='demo-lambda-role')
    if role is None:
        role = iam.create_role(RoleName='demo-lambda-role', AssumeRolePolicyDocument=json.dumps({
            'Version': '2012-10-17', 'Statement': [{'Effect': 'Allow', 'Action': 'sts:AssumeRole',
            'Principal': {'Service': 'lambda.amazonaws.com'}}]}))
    role_arn = role['Role']['Arn']
    client = boto3.client('lambda', **CREDS)
    existing = {f['FunctionName'] for f in client.list_functions()['Functions']}
    for name, runtime, auth in (('demo-legacy-function', 'python3.8', 'NONE'),
                                ('secure-function', 'python3.12', 'AWS_IAM')):
        if name not in existing:
            client.create_function(FunctionName=name, Runtime=runtime, Role=role_arn,
                                   Handler='index.handler', Code={'ZipFile': _lambda_zip()})
        ignore({'ResourceConflictException'}, client.create_function_url_config,
               FunctionName=name, AuthType=auth)
    ignore({'ResourceConflictException'}, client.add_permission,
           FunctionName='demo-legacy-function', StatementId='public-invoke',
           Principal='*', Action='lambda:InvokeFunction')
    print('Lambda demo configuration ready')


def seed_vpc():
    client = boto3.client('ec2', **CREDS)
    vpcs = client.describe_vpcs()['Vpcs']
    secure = _tagged(vpcs, 'secure-vpc')
    vpc = secure['VpcId'] if secure else client.create_vpc(
        CidrBlock='10.50.0.0/16', TagSpecifications=[{
            'ResourceType': 'vpc', 'Tags': [{'Key': 'Name', 'Value': 'secure-vpc'}]}])['Vpc']['VpcId']
    logs = client.describe_flow_logs(Filters=[{'Name': 'resource-id', 'Values': [vpc]}])
    if not logs['FlowLogs']:
        client.create_flow_logs(ResourceIds=[vpc], ResourceType='VPC', TrafficType='ALL',
                                LogDestinationType='s3',
                                LogDestination='arn:aws:s3:::demo-log-bucket')
    # Failing: default VPC has no flow logs (VPC-002) and is in use (VPC-001).
    print('VPC demo configuration ready')


def main():
    failed = []
    for fn in (seed_s3, seed_iam, seed_ec2, seed_s3_phase2, seed_iam_phase2,
               seed_ec2_phase2, seed_ebs, seed_kms, seed_lambda, seed_vpc):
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
