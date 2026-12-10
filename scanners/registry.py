
from scanners.s3_scanner import S3Scanner
from scanners.iam_scanner import IAMScanner
from scanners.sg_scanner import SecurityGroupScanner
from scanners.rds_scanner import RDSScanner
from scanners.cloudtrail_scanner import CloudTrailScanner
from scanners.ebs_scanner import EBSScanner
from scanners.kms_scanner import KMSScanner
from scanners.lambda_scanner import LambdaScanner
from scanners.vpc_scanner import VPCScanner
from scanners.ec2_scanner import EC2Scanner


SCANNER_REGISTRY = [

    S3Scanner,

    IAMScanner,

    SecurityGroupScanner,

    RDSScanner,

    CloudTrailScanner,

    # Phase 2

    EBSScanner,

    KMSScanner,

    LambdaScanner,

    VPCScanner,

    # Phase 5

    EC2Scanner
]
