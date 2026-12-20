# Topic: FATF Tor/VPN Anonymizer and Shared IP/MAC Shell Wallet Detector
# Keywords/Synonyms: Tor exit node, VPN proxy, shared IP, MAC address fingerprint, shell wallets, FATF red flag
# Cloud, Pillar & Subject: AWS | Pillar-10-Real-Time-Transaction-Monitoring-Red-Flag-Detection | Subject-01-FATF-Virtual-Asset-Red-Flag-Detection
# Linked Notes: Subject-01 -> Notes [1]
import os
import uuid
import boto3
from botocore.exceptions import ClientError

EXPECTED_ACCOUNT_ID = os.getenv("AWS_ACCOUNT_ID", "123456789012")
MAX_WALLETS_PER_DEVICE = 2
DEFAULT_TABLE = "fatf-device-fingerprint-guard"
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
        raise PermissionError(f"STS validation failed: {exc}") from exc
    if account_id != EXPECTED_ACCOUNT_ID:
        raise PermissionError(f"Rogue AWS account blocked: {account_id}")
    return account_id

def ensure_table(ddb_client, table_name=DEFAULT_TABLE):
    paginator = ddb_client.get_paginator("list_tables")
    tables = [t for page in paginator.paginate() for t in page.get("TableNames", [])]
    if table_name not in tables:
        ddb_client.create_table(
            TableName=table_name,
            KeySchema=[{"AttributeName": "session_id", "KeyType": "HASH"}],
            AttributeDefinitions=[{"AttributeName": "session_id", "AttributeType": "S"}],
            BillingMode="PAY_PER_REQUEST",
        )
        ddb_client.get_waiter("table_exists").wait(TableName=table_name)
    return ddb_client.describe_table(TableName=table_name)["Table"]["TableStatus"]

def validate_network_fingerprint(is_tor_or_vpn, linked_wallet_count, device_mac, ddb_client=None, sts_client=None, table_name=DEFAULT_TABLE):
    verify_account_lock(sts_client)
    if linked_wallet_count < 1 or not device_mac:
        raise ValueError("Invalid linked wallet count or missing MAC fingerprint")
    if is_tor_or_vpn or linked_wallet_count > MAX_WALLETS_PER_DEVICE:
        raise ValueError(f"FATF Red Flag: Anonymizer ({is_tor_or_vpn}) or {linked_wallet_count} shell wallets on {device_mac}")
    ddb = ddb_client or boto3.client("dynamodb")
    ensure_table(ddb, table_name)
    session_id = str(uuid.uuid5(uuid.NAMESPACE_OID, f"{device_mac}:{linked_wallet_count}"))
    ddb.put_item(TableName=table_name, Item={"session_id": {"S": session_id}, "mac": {"S": device_mac}})
    return {"status": "CLEARED", "session_id": session_id, "endpoint": SERVICE_ENDPOINT}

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
