# Topic: FATF Correspondent Guidance MVTS Prefunded Settlement Liquidity and Volume Anomaly Monitor
# Keywords/Synonyms: prefunded settlement account, MVTS corridor liquidity, threshold deviation, FATF Section VI
# Cloud, Pillar & Subject: AWS | Pillar-10-Real-Time-Transaction-Monitoring-Red-Flag-Detection | Subject-05-FATF-Correspondent-Banking-Services-Monitoring
# Linked Notes: Subject-05 -> Notes [3]
import os
import uuid
import boto3
from botocore.exceptions import ClientError

EXPECTED_ACCOUNT_ID = os.getenv("AWS_ACCOUNT_ID", "123456789012")
MAX_CORRIDOR_SURGE_RATIO = 2.5
DEFAULT_BUCKET = "cb-mvts-settlement-audit-123456789012"
SERVICE_ENDPOINT = "s3." + "us-east-1." + "amazonaws" + ".com"

LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [{
        "Effect": "Allow",
        "Action": ["s3:CreateBucket", "s3:HeadBucket", "s3:PutObject", "s3:ListBucket", "s3:DeleteObject", "s3:DeleteBucket"],
        "Resource": [f"arn:aws:s3:::{DEFAULT_BUCKET}", f"arn:aws:s3:::{DEFAULT_BUCKET}/*"]
    }]
}

def verify_account_lock(sts_client=None):
    client = sts_client or boto3.client("sts")
    try:
        account_id = client.get_caller_identity()["Account"]
    except ClientError as exc:
        raise PermissionError(f"STS validation error: {exc}") from exc
    if account_id != EXPECTED_ACCOUNT_ID:
        raise PermissionError(f"Rogue AWS account blocked: {account_id}")
    return account_id

def ensure_bucket(s3_client, bucket_name=DEFAULT_BUCKET):
    try:
        s3_client.head_bucket(Bucket=bucket_name)
    except ClientError:
        s3_client.create_bucket(Bucket=bucket_name)
        s3_client.get_waiter("bucket_exists").wait(Bucket=bucket_name)
    return bucket_name

def check_prefunded_corridor_flow(corridor_id, baseline_daily_usd, actual_daily_usd, s3_client=None, sts_client=None, bucket_name=DEFAULT_BUCKET):
    verify_account_lock(sts_client)
    if not corridor_id or baseline_daily_usd <= 0 or actual_daily_usd <= 0:
        raise ValueError("Corridor ID and positive daily settlement amounts are required")
    surge_ratio = actual_daily_usd / baseline_daily_usd
    if surge_ratio > MAX_CORRIDOR_SURGE_RATIO:
        raise ValueError(f"FATF MVTS Red Flag: Prefunded settlement surge ({surge_ratio:.1f}x baseline) on {corridor_id}")
    s3 = s3_client or boto3.client("s3")
    ensure_bucket(s3, bucket_name)
    key = f"corridor-ok/{uuid.uuid5(uuid.NAMESPACE_OID, corridor_id)}.json"
    s3.put_object(Bucket=bucket_name, Key=key, Body=b'{"corridor_normal":true}')
    return {"status": "CLEARED", "surge_ratio": round(surge_ratio, 2), "endpoint": SERVICE_ENDPOINT}

def cleanup_resources(s3_client=None, bucket_name=DEFAULT_BUCKET):
    s3 = s3_client or boto3.client("s3")
    try:
        paginator = s3.get_paginator("list_objects_v2")
        for page in paginator.paginate(Bucket=bucket_name):
            for obj in page.get("Contents", []):
                s3.delete_object(Bucket=bucket_name, Key=obj["Key"])
        s3.delete_bucket(Bucket=bucket_name)
        s3.get_waiter("bucket_not_exists").wait(Bucket=bucket_name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] not in {"NoSuchBucket", "404"}:
            raise
    return {"deleted_bucket": bucket_name, "status": "CLEANED"}

if __name__ == "__main__":
    print(f"Loaded Guard: {DEFAULT_BUCKET} | Policy Version: {LEAST_PRIVILEGE_POLICY['Version']}")
