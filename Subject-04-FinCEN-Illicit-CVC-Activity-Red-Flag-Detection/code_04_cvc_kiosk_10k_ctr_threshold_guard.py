# Topic: FinCEN FIN-2019-A003 CVC Kiosk (Crypto ATM) $10,000 CTR Threshold Enforcer
# Keywords/Synonyms: CVC kiosk, Bitcoin ATM, $10,000 CTR threshold, Currency Transaction Report, FIN-2019-A003
# Cloud, Pillar & Subject: AWS | Pillar-10-Real-Time-Transaction-Monitoring-Red-Flag-Detection | Subject-04-FinCEN-Illicit-CVC-Activity-Red-Flag-Detection
# Linked Notes: Subject-04 -> Notes [1, 2]
import os
import uuid
import boto3
from botocore.exceptions import ClientError

EXPECTED_ACCOUNT_ID = os.getenv("AWS_ACCOUNT_ID", "123456789012")
CTR_THRESHOLD_USD = 10000.0
DEFAULT_BUCKET = "cvc-kiosk-ctr-records-123456789012"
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

def enforce_kiosk_ctr_rule(kiosk_id, cash_amount_usd, ctr_queued, s3_client=None, sts_client=None, bucket_name=DEFAULT_BUCKET):
    verify_account_lock(sts_client)
    if not kiosk_id or cash_amount_usd <= 0:
        raise ValueError("Kiosk ID and positive cash amount are required")
    if cash_amount_usd > CTR_THRESHOLD_USD and not ctr_queued:
        raise ValueError(f"BSA/FIN-2019-A003 Violation: Kiosk {kiosk_id} cash tx ${cash_amount_usd} > $10,000 missing CTR")
    s3 = s3_client or boto3.client("s3")
    ensure_bucket(s3, bucket_name)
    key = f"ctr-ok/{uuid.uuid5(uuid.NAMESPACE_OID, f'{kiosk_id}:{cash_amount_usd}')}.json"
    s3.put_object(Bucket=bucket_name, Key=key, Body=b'{"ctr_compliant":true}')
    return {"status": "CLEARED", "audit_key": key, "endpoint": SERVICE_ENDPOINT}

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
