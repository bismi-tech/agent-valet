# Least-privilege execution roles — one per function. The separation of duty is
# the point: the orders role can tokenize (GenerateDataKey) but CANNOT decrypt;
# only the refunds/settlement role is granted kms:Decrypt + read of the tokens
# table, so only it can turn a token back into a PAN. The code mirrors this with
# a caller-role check (handlers.vault.detokenize), failing closed if mis-wired.

data "aws_iam_policy_document" "lambda_assume" {
  statement {
    actions = ["sts:AssumeRole"]
    principals {
      type        = "Service"
      identifiers = ["lambda.amazonaws.com"]
    }
  }
}

# --- orders: tokenize + write orders -------------------------------------- #

resource "aws_iam_role" "orders" {
  name               = "${local.prefix}-orders"
  assume_role_policy = data.aws_iam_policy_document.lambda_assume.json
}

data "aws_iam_policy_document" "orders" {
  statement {
    sid       = "WriteOrders"
    actions   = ["dynamodb:PutItem", "dynamodb:GetItem"]
    resources = [aws_dynamodb_table.orders.arn]
  }
  statement {
    sid       = "WriteTokens"
    actions   = ["dynamodb:PutItem"]
    resources = [aws_dynamodb_table.tokens.arn]
  }
  statement {
    # Envelope encryption only: a data key to encrypt the PAN. NOT Decrypt.
    sid       = "TokenizeWithDataKey"
    actions   = ["kms:GenerateDataKey"]
    resources = [aws_kms_key.vault.arn]
  }
}

resource "aws_iam_role_policy" "orders" {
  name   = "${local.prefix}-orders"
  role   = aws_iam_role.orders.id
  policy = data.aws_iam_policy_document.orders.json
}

# --- refunds: the privileged settlement / detokenizer role ---------------- #

resource "aws_iam_role" "refunds" {
  name               = "${local.prefix}-refunds"
  assume_role_policy = data.aws_iam_policy_document.lambda_assume.json
}

data "aws_iam_policy_document" "refunds" {
  statement {
    sid       = "ReadWriteOrders"
    actions   = ["dynamodb:GetItem", "dynamodb:UpdateItem"]
    resources = [aws_dynamodb_table.orders.arn]
  }
  statement {
    sid       = "ReadTokens"
    actions   = ["dynamodb:GetItem"]
    resources = [aws_dynamodb_table.tokens.arn]
  }
  statement {
    # The ONLY role granted Decrypt on the vault key: detokenize for settlement.
    sid       = "Detokenize"
    actions   = ["kms:Decrypt"]
    resources = [aws_kms_key.vault.arn]
  }
}

resource "aws_iam_role_policy" "refunds" {
  name   = "${local.prefix}-refunds"
  role   = aws_iam_role.refunds.id
  policy = data.aws_iam_policy_document.refunds.json
}

# --- support: tickets only ------------------------------------------------ #

resource "aws_iam_role" "support" {
  name               = "${local.prefix}-support"
  assume_role_policy = data.aws_iam_policy_document.lambda_assume.json
}

data "aws_iam_policy_document" "support" {
  statement {
    sid       = "WriteTickets"
    actions   = ["dynamodb:PutItem", "dynamodb:GetItem"]
    resources = [aws_dynamodb_table.tickets.arn]
  }
}

resource "aws_iam_role_policy" "support" {
  name   = "${local.prefix}-support"
  role   = aws_iam_role.support.id
  policy = data.aws_iam_policy_document.support.json
}

# --- assistant: Bedrock behind the guardrail, no data-store access -------- #

resource "aws_iam_role" "assistant" {
  name               = "${local.prefix}-assistant"
  assume_role_policy = data.aws_iam_policy_document.lambda_assume.json
}

data "aws_iam_policy_document" "assistant" {
  statement {
    sid     = "InvokeModelWithGuardrail"
    actions = ["bedrock:InvokeModel", "bedrock:Converse", "bedrock:ApplyGuardrail"]
    resources = [
      "arn:aws:bedrock:${var.region}::foundation-model/${var.assistant_model_id}",
      aws_bedrock_guardrail.support.guardrail_arn,
    ]
  }
}

resource "aws_iam_role_policy" "assistant" {
  name   = "${local.prefix}-assistant"
  role   = aws_iam_role.assistant.id
  policy = data.aws_iam_policy_document.assistant.json
}

# --- CloudWatch Logs for every function ----------------------------------- #

resource "aws_iam_role_policy_attachment" "basic_execution" {
  for_each = {
    orders    = aws_iam_role.orders.name
    refunds   = aws_iam_role.refunds.name
    support   = aws_iam_role.support.name
    assistant = aws_iam_role.assistant.name
  }
  role       = each.value
  policy_arn = "arn:aws:iam::aws:policy/service-role/AWSLambdaBasicExecutionRole"
}
