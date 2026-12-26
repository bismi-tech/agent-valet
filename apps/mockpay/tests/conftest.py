"""Offline AWS fixtures for the mock payments tests.

Everything runs under moto's ``mock_aws`` — no real AWS account, no network, no
spend. Fixtures create the three DynamoDB tables (orders, tokens, tickets) and a
KMS key, matching what the Terraform in ``apps/mockpay/infra`` provisions.
"""

from __future__ import annotations

from types import SimpleNamespace

import boto3
import pytest
from moto import mock_aws

TEST_REGION = "us-east-1"


@pytest.fixture
def aws_env(monkeypatch):
    # Dummy credentials so botocore is happy; moto intercepts the calls anyway.
    monkeypatch.setenv("AWS_ACCESS_KEY_ID", "testing")
    monkeypatch.setenv("AWS_SECRET_ACCESS_KEY", "testing")
    monkeypatch.setenv("AWS_SESSION_TOKEN", "testing")
    monkeypatch.setenv("AWS_DEFAULT_REGION", TEST_REGION)
    with mock_aws():
        yield


@pytest.fixture
def kms(aws_env):
    return boto3.client("kms", region_name=TEST_REGION)


@pytest.fixture
def key_id(kms):
    return kms.create_key(Description="mockpay vault (test)")["KeyMetadata"]["KeyId"]


@pytest.fixture
def ddb(aws_env):
    return boto3.resource("dynamodb", region_name=TEST_REGION)


@pytest.fixture
def tables(ddb):
    orders = ddb.create_table(
        TableName="mockpay-orders",
        KeySchema=[{"AttributeName": "order_id", "KeyType": "HASH"}],
        AttributeDefinitions=[{"AttributeName": "order_id", "AttributeType": "S"}],
        BillingMode="PAY_PER_REQUEST",
    )
    tokens = ddb.create_table(
        TableName="mockpay-tokens",
        KeySchema=[{"AttributeName": "token", "KeyType": "HASH"}],
        AttributeDefinitions=[{"AttributeName": "token", "AttributeType": "S"}],
        BillingMode="PAY_PER_REQUEST",
    )
    tickets = ddb.create_table(
        TableName="mockpay-tickets",
        KeySchema=[
            {"AttributeName": "ticket_id", "KeyType": "HASH"},
            {"AttributeName": "note_id", "KeyType": "RANGE"},
        ],
        AttributeDefinitions=[
            {"AttributeName": "ticket_id", "AttributeType": "S"},
            {"AttributeName": "note_id", "AttributeType": "S"},
        ],
        BillingMode="PAY_PER_REQUEST",
    )
    return SimpleNamespace(orders=orders, tokens=tokens, tickets=tickets)
