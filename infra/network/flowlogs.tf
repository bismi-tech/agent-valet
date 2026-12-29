# VPC Flow Logs. On by default (the plan test asserts this). CloudWatch Logs is
# the default sink with a retention window; an S3 sink with a matching
# lifecycle expiry can be added too (flow_logs_to_s3).

# ---------------------------------------------------------------------------
# CloudWatch Logs sink
# ---------------------------------------------------------------------------

resource "aws_cloudwatch_log_group" "flow" {
  count             = var.enable_flow_logs ? 1 : 0
  name              = "/agent-valet/vpc/flow-logs"
  retention_in_days = var.flow_log_retention_days
}

data "aws_iam_policy_document" "flow_assume" {
  statement {
    actions = ["sts:AssumeRole"]
    principals {
      type        = "Service"
      identifiers = ["vpc-flow-logs.amazonaws.com"]
    }
  }
}

data "aws_iam_policy_document" "flow_publish" {
  statement {
    actions = [
      "logs:CreateLogGroup",
      "logs:CreateLogStream",
      "logs:PutLogEvents",
      "logs:DescribeLogGroups",
      "logs:DescribeLogStreams",
    ]
    resources = ["*"]
  }
}

resource "aws_iam_role" "flow" {
  count              = var.enable_flow_logs ? 1 : 0
  name               = "${local.prefix}-flow-logs"
  assume_role_policy = data.aws_iam_policy_document.flow_assume.json
}

resource "aws_iam_role_policy" "flow" {
  count  = var.enable_flow_logs ? 1 : 0
  name   = "publish-flow-logs"
  role   = aws_iam_role.flow[0].id
  policy = data.aws_iam_policy_document.flow_publish.json
}

resource "aws_flow_log" "cw" {
  count                = var.enable_flow_logs ? 1 : 0
  vpc_id               = aws_vpc.this.id
  traffic_type         = "ALL"
  log_destination_type = "cloud-watch-logs"
  log_destination      = aws_cloudwatch_log_group.flow[0].arn
  iam_role_arn         = aws_iam_role.flow[0].arn
  tags                 = { Name = "${local.prefix}-flow-cw" }
}

# ---------------------------------------------------------------------------
# Optional S3 sink
# ---------------------------------------------------------------------------

resource "aws_s3_bucket" "flow" {
  count         = var.enable_flow_logs && var.flow_logs_to_s3 ? 1 : 0
  bucket        = "${local.prefix}-flow-logs-${var.lab_account_id}"
  force_destroy = true
}

resource "aws_s3_bucket_public_access_block" "flow" {
  count                   = var.enable_flow_logs && var.flow_logs_to_s3 ? 1 : 0
  bucket                  = aws_s3_bucket.flow[0].id
  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}

resource "aws_s3_bucket_lifecycle_configuration" "flow" {
  count  = var.enable_flow_logs && var.flow_logs_to_s3 ? 1 : 0
  bucket = aws_s3_bucket.flow[0].id
  rule {
    id     = "expire-flow-logs"
    status = "Enabled"
    filter {}
    expiration {
      days = var.flow_log_retention_days
    }
  }
}

resource "aws_flow_log" "s3" {
  count                = var.enable_flow_logs && var.flow_logs_to_s3 ? 1 : 0
  vpc_id               = aws_vpc.this.id
  traffic_type         = "ALL"
  log_destination_type = "s3"
  log_destination      = aws_s3_bucket.flow[0].arn
  tags                 = { Name = "${local.prefix}-flow-s3" }
}
