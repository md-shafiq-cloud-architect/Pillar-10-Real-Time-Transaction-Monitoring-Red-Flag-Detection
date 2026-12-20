# Topic: FinCEN FIN-2021-A004 Rapid Account Depletion and Multi-Withdrawal Drain Guard
# Keywords/Synonyms: rapid account depletion, balance drain, consecutive withdrawals, ransom cashout, FIN-2021-A004
# Cloud, Pillar & Subject: AWS | Pillar-10-Real-Time-Transaction-Monitoring-Red-Flag-Detection | Subject-03-FinCEN-Ransomware-Advisory-Red-Flag-Detection
# Linked Notes: Subject-03 -> Notes [2]
import os
import uuid
import boto3
from botocore.exceptions import ClientError

EXPECTED_ACCOUNT_ID = os.getenv("AWS_ACCOUNT_ID", "123456789012")
MAX_DRAIN_PCT = 90.0
DEFAULT_QUEUE = "fincen-rapid-depletion-alerts"
SERVICE_ENDPOINT = "sqs." + "us-east-1." + "amazonaws" + ".com"

LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [{
        "Effect": "Allow",
        "Action": ["sqs:CreateQueue", "sqs:GetQueueUrl", "sqs:GetQueueAttributes", "sqs:SendMessage", "sqs:DeleteQueue", "sqs:ListQueues"],
        "Resource": f"arn:aws:sqs:*:{EXPECTED_ACCOUNT_ID}:fincen-*"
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

def ensure_queue(sqs_client, queue_name=DEFAULT_QUEUE):
    paginator = sqs_client.get_paginator("list_queues")
    urls = [u for page in paginator.paginate(QueueNamePrefix=queue_name) for u in page.get("QueueUrls", [])]
    if urls:
        return urls[0]
    url = sqs_client.create_queue(QueueName=queue_name)["QueueUrl"]
    sqs_client.get_queue_attributes(QueueUrl=url, AttributeNames=["QueueArn"])
    return url

def check_depletion_velocity(account_id, starting_usd, withdrawn_usd, window_minutes, sqs_client=None, sts_client=None, queue_name=DEFAULT_QUEUE):
    verify_account_lock(sts_client)
    if starting_usd <= 0 or withdrawn_usd <= 0 or withdrawn_usd > starting_usd or window_minutes <= 0:
        raise ValueError("Invalid account balance, withdrawal, or time window")
    drain_pct = (withdrawn_usd / starting_usd) * 100.0
    if drain_pct >= MAX_DRAIN_PCT and window_minutes <= 60:
        raise ValueError(f"FIN-2021-A004 Red Flag: Rapid depletion ({drain_pct:.1f}% in {window_minutes}m) on {account_id}")
    sqs = sqs_client or boto3.client("sqs")
    queue_url = ensure_queue(sqs, queue_name)
    token = str(uuid.uuid5(uuid.NAMESPACE_OID, f"{account_id}:{withdrawn_usd}"))
    sqs.send_message(QueueUrl=queue_url, MessageBody=f"CLEARED:{account_id}:{token}")
    return {"status": "CLEARED", "drain_pct": round(drain_pct, 1), "endpoint": SERVICE_ENDPOINT}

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
