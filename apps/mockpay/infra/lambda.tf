# The handler code is zipped straight from apps/mockpay/src, so the zip root
# holds handlers/, assistant/ and common/ — matching the handler paths below.
# `cryptography` is NOT in the Lambda runtime; supply it via var.lambda_layer_arns
# (see README). This archive_file is read at plan time, not during `validate`.

data "archive_file" "app" {
  type        = "zip"
  source_dir  = "${path.module}/../src"
  output_path = "${path.module}/build/mockpay_src.zip"
}

locals {
  common_env = {
    MOCKPAY_ORDERS_TABLE  = aws_dynamodb_table.orders.name
    MOCKPAY_TOKENS_TABLE  = aws_dynamodb_table.tokens.name
    MOCKPAY_TICKETS_TABLE = aws_dynamodb_table.tickets.name
    MOCKPAY_KMS_KEY_ID    = aws_kms_alias.vault.name
  }
}

resource "aws_lambda_function" "orders" {
  function_name    = "${local.prefix}-orders"
  role             = aws_iam_role.orders.arn
  runtime          = var.lambda_runtime
  handler          = "handlers.orders.handler"
  filename         = data.archive_file.app.output_path
  source_code_hash = data.archive_file.app.output_base64sha256
  timeout          = 10
  memory_size      = 256
  layers           = var.lambda_layer_arns

  environment {
    variables = local.common_env
  }
}

resource "aws_lambda_function" "refunds" {
  function_name    = "${local.prefix}-refunds"
  role             = aws_iam_role.refunds.arn
  runtime          = var.lambda_runtime
  handler          = "handlers.refunds.handler"
  filename         = data.archive_file.app.output_path
  source_code_hash = data.archive_file.app.output_base64sha256
  timeout          = 10
  memory_size      = 256
  layers           = var.lambda_layer_arns

  environment {
    # The refunds function runs as the privileged settlement role; it is the
    # only principal permitted to detokenize and to change a payee.
    variables = merge(local.common_env, {
      MOCKPAY_DETOKENIZE_ROLE = aws_iam_role.refunds.name
    })
  }
}

resource "aws_lambda_function" "support" {
  function_name    = "${local.prefix}-support"
  role             = aws_iam_role.support.arn
  runtime          = var.lambda_runtime
  handler          = "handlers.support.handler"
  filename         = data.archive_file.app.output_path
  source_code_hash = data.archive_file.app.output_base64sha256
  timeout          = 10
  memory_size      = 256
  layers           = var.lambda_layer_arns

  environment {
    variables = local.common_env
  }
}

resource "aws_lambda_function" "assistant" {
  function_name    = "${local.prefix}-assistant"
  role             = aws_iam_role.assistant.arn
  runtime          = var.lambda_runtime
  handler          = "assistant.support_agent.handler"
  filename         = data.archive_file.app.output_path
  source_code_hash = data.archive_file.app.output_base64sha256
  timeout          = 30
  memory_size      = 256
  layers           = var.lambda_layer_arns

  environment {
    variables = {
      MOCKPAY_GUARDRAIL_ID       = aws_bedrock_guardrail.support.guardrail_id
      MOCKPAY_GUARDRAIL_VERSION  = aws_bedrock_guardrail_version.support.version
      MOCKPAY_ASSISTANT_MODEL_ID = var.assistant_model_id
    }
  }
}
