# Topic: FATF TBML Startup High-Risk Trade Volume and Complex Letter of Credit Guard
# Keywords/Synonyms: new company high volume, complex Letter of Credit, LC amendment abuse, high-risk sector, TBML
# Cloud, Pillar & Subject: AWS | Pillar-10-Real-Time-Transaction-Monitoring-Red-Flag-Detection | Subject-02-Trade-Based-Money-Laundering-Risk-Indicators
# Linked Notes: Subject-02 -> Notes [1]
import os
import uuid
import boto3
from botocore.exceptions import ClientError

EXPECTED_ACCOUNT_ID = os.getenv("AWS_ACCOUNT_ID", "123456789012")
NEW_FIRM_MAX_DAYS = 90
STARTUP_VOLUME_CAP_USD = 100000.0
MAX_LC_AMENDMENTS = 2
DEFAULT_QUEUE = "tbml-startup-lc-alerts"
SERVICE_ENDPOINT = "sqs." + "us-east-1." + "amazonaws" + ".com"

LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [{
        "Effect": "Allow",
        "Action": ["sqs:CreateQueue", "sqs:GetQueueUrl", "sqs:GetQueueAttributes", "sqs:SendMessage", "sqs:DeleteQueue", "sqs:ListQueues"],
        "Resource": f"arn:aws:sqs:*:{EXPECTED_ACCOUNT_ID}:tbml-*"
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

def inspect_startup_and_lc_terms(firm_age_days, trade_usd, lc_amendments, sqs_client=None, sts_client=None, queue_name=DEFAULT_QUEUE):
    verify_account_lock(sts_client)
    if firm_age_days < 0 or trade_usd <= 0 or lc_amendments < 0:
        raise ValueError("Invalid firm age, trade amount, or LC amendment count")
    if (firm_age_days <= NEW_FIRM_MAX_DAYS and trade_usd > STARTUP_VOLUME_CAP_USD) or lc_amendments > MAX_LC_AMENDMENTS:
        raise ValueError(f"TBML Red Flag: Startup spike (${trade_usd}) or excessive LC amendments ({lc_amendments})")
    sqs = sqs_client or boto3.client("sqs")
    queue_url = ensure_queue(sqs, queue_name)
    token = str(uuid.uuid5(uuid.NAMESPACE_OID, f"{firm_age_days}:{trade_usd}:{lc_amendments}"))
    sqs.send_message(QueueUrl=queue_url, MessageBody=f"CLEARED:{token}")
    return {"status": "CLEARED", "token": token, "endpoint": SERVICE_ENDPOINT}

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
