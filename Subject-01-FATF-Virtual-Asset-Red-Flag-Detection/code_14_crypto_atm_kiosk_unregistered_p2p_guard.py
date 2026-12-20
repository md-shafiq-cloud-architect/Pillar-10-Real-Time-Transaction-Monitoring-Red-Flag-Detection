# Topic: FATF Crypto ATM/Kiosk and Unregistered P2P/OTC Broker CDD Guard
# Keywords/Synonyms: crypto ATM, Bitcoin kiosk, unregistered P2P, OTC broker, no CDD cash conversion, FATF red flag
# Cloud, Pillar & Subject: AWS | Pillar-10-Real-Time-Transaction-Monitoring-Red-Flag-Detection | Subject-01-FATF-Virtual-Asset-Red-Flag-Detection
# Linked Notes: Subject-01 -> Notes [3]
import os
import uuid
import boto3
from botocore.exceptions import ClientError

EXPECTED_ACCOUNT_ID = os.getenv("AWS_ACCOUNT_ID", "123456789012")
KIOSK_CDD_LIMIT_USD = 1000.0
DEFAULT_TABLE = "fatf-kiosk-otc-cdd-guard"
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
        raise PermissionError(f"STS validation error: {exc}") from exc
    if account_id != EXPECTED_ACCOUNT_ID:
        raise PermissionError(f"Rogue AWS account blocked: {account_id}")
    return account_id

def ensure_table(ddb_client, table_name=DEFAULT_TABLE):
    paginator = ddb_client.get_paginator("list_tables")
    tables = [t for page in paginator.paginate() for t in page.get("TableNames", [])]
    if table_name not in tables:
        ddb_client.create_table(
            TableName=table_name,
            KeySchema=[{"AttributeName": "kiosk_tx_id", "KeyType": "HASH"}],
            AttributeDefinitions=[{"AttributeName": "kiosk_tx_id", "AttributeType": "S"}],
            BillingMode="PAY_PER_REQUEST",
        )
        ddb_client.get_waiter("table_exists").wait(TableName=table_name)
    return ddb_client.describe_table(TableName=table_name)["Table"]["TableStatus"]

def enforce_kiosk_and_otc_cdd(channel_type, amount_usd, cdd_completed, broker_registered, ddb_client=None, sts_client=None, table_name=DEFAULT_TABLE):
    verify_account_lock(sts_client)
    if amount_usd <= 0 or not channel_type:
        raise ValueError("Invalid channel type or non-positive amount")
    if channel_type.upper() in {"CRYPTO_ATM", "KIOSK"} and amount_usd > KIOSK_CDD_LIMIT_USD and not cdd_completed:
        raise ValueError(f"FATF Red Flag: Crypto ATM transaction ${amount_usd} exceeds CDD limit without KYC")
    if channel_type.upper() in {"P2P", "OTC_BROKER"} and not broker_registered:
        raise ValueError(f"FATF Red Flag: Unregistered {channel_type} broker blocked")
    ddb = ddb_client or boto3.client("dynamodb")
    ensure_table(ddb, table_name)
    tx_id = str(uuid.uuid5(uuid.NAMESPACE_OID, f"{channel_type}:{amount_usd}"))
    ddb.put_item(TableName=table_name, Item={"kiosk_tx_id": {"S": tx_id}, "channel": {"S": channel_type}})
    return {"status": "CLEARED", "kiosk_tx_id": tx_id, "endpoint": SERVICE_ENDPOINT}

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
