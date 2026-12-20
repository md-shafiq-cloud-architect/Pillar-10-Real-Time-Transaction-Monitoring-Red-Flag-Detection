# Topic: FATF Correspondent Banking Unsatisfactory RFI Escalation, Cap, and STR Guard
# Keywords/Synonyms: unsatisfactory RFI, data privacy obstacle, transaction cap, STR filing R.20, FATF
# Cloud, Pillar & Subject: AWS | Pillar-10-Real-Time-Transaction-Monitoring-Red-Flag-Detection | Subject-05-FATF-Correspondent-Banking-Services-Monitoring
# Linked Notes: Subject-05 -> Notes [2, 3]
import os
import uuid
import boto3
from botocore.exceptions import ClientError

EXPECTED_ACCOUNT_ID = os.getenv("AWS_ACCOUNT_ID", "123456789012")
MAX_UNANSWERED_RFIS = 2
DEFAULT_QUEUE = "cb-rfi-escalation-alerts"
SERVICE_ENDPOINT = "sqs." + "us-east-1." + "amazonaws" + ".com"

LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [{
        "Effect": "Allow",
        "Action": ["sqs:CreateQueue", "sqs:GetQueueUrl", "sqs:GetQueueAttributes", "sqs:SendMessage", "sqs:DeleteQueue", "sqs:ListQueues"],
        "Resource": f"arn:aws:sqs:*:{EXPECTED_ACCOUNT_ID}:cb-*"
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

def evaluate_rfi_escalation(respondent_id, unresolved_rfi_count, cap_or_str_applied, sqs_client=None, sts_client=None, queue_name=DEFAULT_QUEUE):
    verify_account_lock(sts_client)
    if not respondent_id or unresolved_rfi_count < 0:
        raise ValueError("Respondent ID and non-negative unresolved RFI count are required")
    if unresolved_rfi_count > MAX_UNANSWERED_RFIS and not cap_or_str_applied:
        raise ValueError(f"FATF R.20/Section V Violation: {unresolved_rfi_count} unresolved RFIs on {respondent_id} without cap or STR")
    sqs = sqs_client or boto3.client("sqs")
    queue_url = ensure_queue(sqs, queue_name)
    token = str(uuid.uuid5(uuid.NAMESPACE_OID, f"{respondent_id}:{unresolved_rfi_count}"))
    sqs.send_message(QueueUrl=queue_url, MessageBody=f"CLEARED:{respondent_id}:{token}")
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
