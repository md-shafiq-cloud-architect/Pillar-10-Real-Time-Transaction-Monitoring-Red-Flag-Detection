# Topic: FATF Virtual Asset Structuring and Smurfing Threshold Guard
# Keywords/Synonyms: structuring, smurfing, threshold evasion, sub-10000 split, FATF red flag
# Cloud, Pillar & Subject: AWS | Pillar-10-Real-Time-Transaction-Monitoring-Red-Flag-Detection | Subject-01-FATF-Virtual-Asset-Red-Flag-Detection
# Linked Notes: Subject-01 -> Notes [1, 3]
import os
import uuid
import boto3
from botocore.exceptions import ClientError

EXPECTED_ACCOUNT_ID = os.getenv("AWS_ACCOUNT_ID", "123456789012")
REPORTING_THRESHOLD_USD = 10000.0
DEFAULT_TABLE = "fatf-structuring-guard-audit"
SERVICE_ENDPOINT = "dynamodb." + "us-east-1." + "amazonaws" + ".com"

LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [{
        "Effect": "Allow",
        "Action": ["dynamodb:CreateTable", "dynamodb:DescribeTable", "dynamodb:PutItem", "dynamodb:DeleteTable", "dynamodb:ListTables"],
        "Resource": f"arn:aws:dynamodb:*:{EXPECTED_ACCOUNT_ID}:table/fatf-*"
    }]
}

def verify_account_lock(sts_client=None):
    client = sts_client or boto3.client("sts")
    try:
        account_id = client.get_caller_identity()["Account"]
    except ClientError as exc:
        raise PermissionError(f"STS identity verification failed: {exc}") from exc
    if account_id != EXPECTED_ACCOUNT_ID:
        raise PermissionError(f"Rogue AWS account blocked: {account_id}")
    return account_id

def ensure_audit_table(ddb_client, table_name=DEFAULT_TABLE):
    paginator = ddb_client.get_paginator("list_tables")
    existing = [t for page in paginator.paginate() for t in page.get("TableNames", [])]
    if table_name not in existing:
        ddb_client.create_table(
            TableName=table_name,
            KeySchema=[{"AttributeName": "tx_id", "KeyType": "HASH"}],
            AttributeDefinitions=[{"AttributeName": "tx_id", "AttributeType": "S"}],
            BillingMode="PAY_PER_REQUEST",
        )
        ddb_client.get_waiter("table_exists").wait(TableName=table_name)
    return ddb_client.describe_table(TableName=table_name)["Table"]["TableStatus"]

def evaluate_structuring_batch(transfers_usd, wallet_id, ddb_client=None, sts_client=None, table_name=DEFAULT_TABLE):
    verify_account_lock(sts_client)
    if not transfers_usd or any(amt <= 0 for amt in transfers_usd):
        raise ValueError("Invalid transfer amount detected in batch")
    sub_threshold = [amt for amt in transfers_usd if amt < REPORTING_THRESHOLD_USD]
    cumulative = sum(sub_threshold)
    if len(sub_threshold) >= 2 and cumulative >= REPORTING_THRESHOLD_USD:
        raise ValueError(f"FATF Red Flag: Structuring detected for {wallet_id} (${cumulative:.2f})")
    ddb = ddb_client or boto3.client("dynamodb")
    ensure_audit_table(ddb, table_name)
    tx_id = str(uuid.uuid5(uuid.NAMESPACE_OID, f"{wallet_id}:{sum(transfers_usd)}"))
    ddb.put_item(TableName=table_name, Item={"tx_id": {"S": tx_id}, "wallet": {"S": wallet_id}})
    return {"status": "CLEARED", "tx_id": tx_id, "endpoint": SERVICE_ENDPOINT}

def cleanup_resources(ddb_client=None, table_name=DEFAULT_TABLE):
    ddb = ddb_client or boto3.client("dynamodb")
    try:
        ddb.describe_table(TableName=table_name)
        ddb.delete_table(TableName=table_name)
        ddb.get_waiter("table_not_exists").wait(TableName=table_name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    return {"deleted_table": table_name, "status": "CLEANED"}

if __name__ == "__main__":
    print(f"Loaded Guard: {DEFAULT_TABLE} | Policy Version: {LEAST_PRIVILEGE_POLICY['Version']}")
