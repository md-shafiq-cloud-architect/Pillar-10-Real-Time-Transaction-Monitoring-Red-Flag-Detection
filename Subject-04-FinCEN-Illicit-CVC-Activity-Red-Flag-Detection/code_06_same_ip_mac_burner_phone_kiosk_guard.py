# Topic: FinCEN FIN-2019-A003 Shared IP/MAC Wallets and Burner Phone/Disposable Email Guard
# Keywords/Synonyms: same IP wallets, shared MAC address, burner phone kiosk, disposable email, FIN-2019-A003
# Cloud, Pillar & Subject: AWS | Pillar-10-Real-Time-Transaction-Monitoring-Red-Flag-Detection | Subject-04-FinCEN-Illicit-CVC-Activity-Red-Flag-Detection
# Linked Notes: Subject-04 -> Notes [2]
import os
import uuid
import boto3
from botocore.exceptions import ClientError

EXPECTED_ACCOUNT_ID = os.getenv("AWS_ACCOUNT_ID", "123456789012")
MAX_WALLETS_PER_IP = 2
DEFAULT_QUEUE = "cvc-device-burner-alerts"
SERVICE_ENDPOINT = "sqs." + "us-east-1." + "amazonaws" + ".com"

LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [{
        "Effect": "Allow",
        "Action": ["sqs:CreateQueue", "sqs:GetQueueUrl", "sqs:GetQueueAttributes", "sqs:SendMessage", "sqs:DeleteQueue", "sqs:ListQueues"],
        "Resource": f"arn:aws:sqs:*:{EXPECTED_ACCOUNT_ID}:cvc-*"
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

def inspect_device_and_contact(ip_addr, wallets_on_ip, is_burner_or_disposable, sqs_client=None, sts_client=None, queue_name=DEFAULT_QUEUE):
    verify_account_lock(sts_client)
    if not ip_addr or wallets_on_ip < 1:
        raise ValueError("Invalid IP address or wallet count")
    if wallets_on_ip > MAX_WALLETS_PER_IP or is_burner_or_disposable:
        raise ValueError(f"FIN-2019-A003 Red Flag: {wallets_on_ip} wallets on IP {ip_addr} or burner phone/email used")
    sqs = sqs_client or boto3.client("sqs")
    queue_url = ensure_queue(sqs, queue_name)
    token = str(uuid.uuid5(uuid.NAMESPACE_OID, f"{ip_addr}:{wallets_on_ip}"))
    sqs.send_message(QueueUrl=queue_url, MessageBody=f"CLEARED:{ip_addr}:{token}")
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
