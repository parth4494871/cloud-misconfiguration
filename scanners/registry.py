
from scanners.s3_scanner import S3Scanner
from scanners.iam_scanner import IAMScanner
from scanners.sg_scanner import SecurityGroupScanner
from scanners.rds_scanner import RDSScanner
from scanners.cloudtrail_scanner import CloudTrailScanner


SCANNER_REGISTRY = [

    S3Scanner,

    IAMScanner,

    SecurityGroupScanner,

    RDSScanner,

    CloudTrailScanner
]
