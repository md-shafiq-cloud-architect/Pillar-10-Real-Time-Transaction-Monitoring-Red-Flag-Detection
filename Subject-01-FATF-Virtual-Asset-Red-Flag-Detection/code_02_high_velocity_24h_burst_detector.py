# Topic: FATF High-Velocity 24-Hour Consecutive Transfer Burst Detector
# Keywords/Synonyms: high velocity, 24h burst, rapid transfers, consecutive crypto volume, FATF red flag
# Cloud, Pillar & Subject: AWS | Pillar-10-Real-Time-Transaction-Monitoring-Red-Flag-Detection | Subject-01-FATF-Virtual-Asset-Red-Flag-Detection
# Linked Notes: Subject-01 -> Notes [1]
import os
import uuid
import boto3
from botocore.exceptions import ClientError

EXPECTED_ACCOUNT_ID = os.getenv("AWS_ACCOUNT_ID", "123456789012")
MAX_24H_HIGH_VALUE_COUNT = 3
HIGH_VALUE_FLOOR_USD = 5000.0
DEFAULT_QUEUE = "fatf-velocity-burst-alerts"
SERVICE_ENDPOINT = "sqs." + "us-east-1." + "amazonaws" + ".com"

LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [{
        "Effect": "Allow",
        "Action": ["sqs:CreateQueue", "sqs:GetQueueUrl", "sqs:GetQueueAttributes", "sqs:SendMessage", "sqs:DeleteQueue", "sqs:ListQueues"],
        "Resource": f"arn:aws:sqs:*:{EXPECTED_ACCOUNT_ID}:fatf-*"
    }]
}

def verify_account_lock(sts_client=None):
    client = sts_client or boto3.client("sts")
    try:
        account_id = client.get_caller_identity()["Account"]
    except ClientError as exc:
        raise PermissionError(f"STS verification failed: {exc}") from exc
    if account_id != EXPECTED_ACCOUNT_ID:
        raise PermissionError(f"Unauthorized AWS account blocked: {account_id}")
    return account_id

def ensure_alert_queue(sqs_client, queue_name=DEFAULT_QUEUE):
    paginator = sqs_client.get_paginator("list_queues")
    urls = [u for page in paginator.paginate(QueueNamePrefix=queue_name) for u in page.get("QueueUrls", [])]
    if urls:
        return urls[0]
    url = sqs_client.create_queue(QueueName=queue_name)["QueueUrl"]
    sqs_client.get_queue_attributes(QueueUrl=url, AttributeNames=["QueueArn"])
    return url

def inspect_24h_velocity(transfers_24h, account_ref, sqs_client=None, sts_client=None, queue_name=DEFAULT_QUEUE):
    verify_account_lock(sts_client)
    if not transfers_24h or any(v <= 0 for v in transfers_24h):
        raise ValueError("Invalid negative or empty transfer list")
    burst_hits = [v for v in transfers_24h if v >= HIGH_VALUE_FLOOR_USD]
    if len(burst_hits) > MAX_24H_HIGH_VALUE_COUNT:
        raise ValueError(f"FATF Red Flag: 24h high-value velocity burst ({len(burst_hits)} txns) for {account_ref}")
    sqs = sqs_client or boto3.client("sqs")
    queue_url = ensure_alert_queue(sqs, queue_name)
    dedup_id = str(uuid.uuid5(uuid.NAMESPACE_OID, f"{account_ref}:{len(transfers_24h)}"))
    sqs.send_message(QueueUrl=queue_url, MessageBody=f"CLEARED:{account_ref}:{dedup_id}")
    return {"status": "CLEARED", "dedup_id": dedup_id, "endpoint": SERVICE_ENDPOINT}

def cleanup_resources(sqs_client=None, queue_name=DEFAULT_QUEUE):
    sqs = sqs_client or boto3.client("sqs")
    try:
        url = sqs.get_queue_url(QueueName=queue_name)["QueueUrl"]
        sqs.delete_queue(QueueUrl=url)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "AWS.SimpleQueueService.NonExistentQueue":
            raise
    return {"deleted_queue": queue_name, "status": "CLEANED"}

if __name__ == "__main__":
    print(f"Loaded Guard: {DEFAULT_QUEUE} | Policy Version: {LEAST_PRIVILEGE_POLICY['Version']}")
