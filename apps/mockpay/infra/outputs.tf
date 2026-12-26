output "api_endpoint" {
  description = "Base URL of the mock bank HTTP API"
  value       = aws_apigatewayv2_api.mockpay.api_endpoint
}

output "orders_table" {
  value = aws_dynamodb_table.orders.name
}

output "tokens_table" {
  value = aws_dynamodb_table.tokens.name
}

output "tickets_table" {
  value = aws_dynamodb_table.tickets.name
}

output "vault_key_alias" {
  value = aws_kms_alias.vault.name
}

output "guardrail_id" {
  value = aws_bedrock_guardrail.support.guardrail_id
}

output "guardrail_version" {
  value = aws_bedrock_guardrail_version.support.version
}

output "detokenize_role" {
  description = "The single role permitted to detokenize / change a payee"
  value       = aws_iam_role.refunds.name
}
