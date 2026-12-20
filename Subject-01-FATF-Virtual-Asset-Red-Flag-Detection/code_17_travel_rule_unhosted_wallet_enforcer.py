# Topic: FATF Recommendation 15 Travel Rule and Unhosted Wallet P2P Enforcer
# Keywords/Synonyms: Travel Rule, Recommendation 15, INR.15, originator beneficiary payload, unhosted wallet P2P, FATF
# Cloud, Pillar & Subject: AWS | Pillar-10-Real-Time-Transaction-Monitoring-Red-Flag-Detection | Subject-01-FATF-Virtual-Asset-Red-Flag-Detection
# Linked Notes: Subject-01 -> Notes [3]
import os
import uuid
import boto3
from botocore.exceptions import ClientError

EXPECTED_ACCOUNT_ID = os.getenv("AWS_ACCOUNT_ID", "123456789012")
TRAVEL_RULE_THRESHOLD_USD = 1000.0
DEFAULT_BUCKET = "fatf-travel-rule-payloads-123456789012"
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

def enforce_travel_rule(amount_usd, originator_name, beneficiary_name, is_unhosted_wallet, wallet_ownership_verified, s3_client=None, sts_client=None, bucket_name=DEFAULT_BUCKET):
    verify_account_lock(sts_client)
    if amount_usd <= 0:
        raise ValueError("Transfer amount must be positive")
    if amount_usd >= TRAVEL_RULE_THRESHOLD_USD and (not originator_name or not beneficiary_name):
        raise ValueError("FATF R.15 Violation: Missing originator or beneficiary Travel Rule data")
    if is_unhosted_wallet and amount_usd >= TRAVEL_RULE_THRESHOLD_USD and not wallet_ownership_verified:
        raise ValueError("FATF R.15 Violation: Unhosted wallet ownership proof missing for high-value P2P transfer")
    s3 = s3_client or boto3.client("s3")
    ensure_bucket(s3, bucket_name)
    key = f"ivms101/{uuid.uuid5(uuid.NAMESPACE_OID, f'{originator_name}:{beneficiary_name}:{amount_usd}')}.json"
    s3.put_object(Bucket=bucket_name, Key=key, Body=b'{"travel_rule":"COMPLIANT"}')
    return {"status": "CLEARED", "ivms_key": key, "endpoint": SERVICE_ENDPOINT}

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
