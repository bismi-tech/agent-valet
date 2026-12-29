# HTTP API fronting the functions. The vault is INTERNAL — there is no public
# detokenize route; only the refunds function (settlement role) can decrypt, and
# it does so in-process. Routes:
#   POST /orders          -> orders
#   POST /refunds         -> refunds (refund to the payee on file)
#   POST /refunds/payee   -> refunds (privileged payee change)
#   POST /support/notes   -> support (DLP-masked)
#   POST /assistant       -> assistant (guardrailed)
#
# Routes use AWS_IAM authorization so the caller's role is known to the handlers
# (the payee-change control checks it). Wire a real authorizer before any
# non-lab use.

resource "aws_apigatewayv2_api" "mockpay" {
  name          = "${local.prefix}-api"
  protocol_type = "HTTP"
}

resource "aws_apigatewayv2_stage" "default" {
  api_id      = aws_apigatewayv2_api.mockpay.id
  name        = "$default"
  auto_deploy = true
}

locals {
  routes = {
    orders        = { method = "POST", path = "/orders", fn = aws_lambda_function.orders }
    refunds       = { method = "POST", path = "/refunds", fn = aws_lambda_function.refunds }
    refunds_payee = { method = "POST", path = "/refunds/payee", fn = aws_lambda_function.refunds }
    support       = { method = "POST", path = "/support/notes", fn = aws_lambda_function.support }
    assistant     = { method = "POST", path = "/assistant", fn = aws_lambda_function.assistant }
  }
}

resource "aws_apigatewayv2_integration" "route" {
  for_each               = local.routes
  api_id                 = aws_apigatewayv2_api.mockpay.id
  integration_type       = "AWS_PROXY"
  integration_uri        = each.value.fn.invoke_arn
  payload_format_version = "2.0"
}

resource "aws_apigatewayv2_route" "route" {
  for_each           = local.routes
  api_id             = aws_apigatewayv2_api.mockpay.id
  route_key          = "${each.value.method} ${each.value.path}"
  target             = "integrations/${aws_apigatewayv2_integration.route[each.key].id}"
  authorization_type = "AWS_IAM"
}

resource "aws_lambda_permission" "apigw" {
  for_each      = local.routes
  statement_id  = "AllowApiGwInvoke-${each.key}"
  action        = "lambda:InvokeFunction"
  function_name = each.value.fn.function_name
  principal     = "apigateway.amazonaws.com"
  source_arn    = "${aws_apigatewayv2_api.mockpay.execution_arn}/*/*"
}
