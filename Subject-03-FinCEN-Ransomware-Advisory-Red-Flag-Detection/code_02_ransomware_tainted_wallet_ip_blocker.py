# Topic: FinCEN FIN-2021-A004 Ransomware Wallet, Malware Hash, and Attacker IP Blocker
# Keywords/Synonyms: DarkSide, REvil, LockBit, malware hash, attacker IP, ransomware wallet, FIN-2021-A004
# Cloud, Pillar & Subject: AWS | Pillar-10-Real-Time-Transaction-Monitoring-Red-Flag-Detection | Subject-03-FinCEN-Ransomware-Advisory-Red-Flag-Detection
# Linked Notes: Subject-03 -> Notes [1, 2]
import os
import uuid
import boto3
from botocore.exceptions import ClientError

EXPECTED_ACCOUNT_ID = os.getenv("AWS_ACCOUNT_ID", "123456789012")
KNOWN_RANSOM_PREFIXES = ("bc1qdarkside", "0xrevil", "bc1qlockbit", "0xalphv")
DEFAULT_BUCKET = "fincen-ransom-ioc-forensics-123456789012"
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

def block_ransomware_iocs(dest_wallet, it_malware_alert, attacker_ip_match, s3_client=None, sts_client=None, bucket_name=DEFAULT_BUCKET):
    verify_account_lock(sts_client)
    if not dest_wallet:
        raise ValueError("Destination wallet address is required")
    if dest_wallet.lower().startswith(KNOWN_RANSOM_PREFIXES) or it_malware_alert or attacker_ip_match:
        raise ValueError(f"FIN-2021-A004 Red Flag: Ransomware IoC match blocked for {dest_wallet}")
    s3 = s3_client or boto3.client("s3")
    ensure_bucket(s3, bucket_name)
    key = f"ioc-cleared/{uuid.uuid5(uuid.NAMESPACE_OID, dest_wallet)}.json"
    s3.put_object(Bucket=bucket_name, Key=key, Body=b'{"ioc_clean":true}')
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
