# Break-glass identity + alerting.
#
# The break-glass identity is the escape hatch for when Identity Center or TEAM
# is unavailable (for example the SSO instance itself is broken). It holds full
# admin, its credentials are sealed and MFA-protected (set manually — see
# README), and its use is meant to be rare. The deal is: you may use it, but
# every sign-in or role assumption fires an alert, so nobody uses it quietly.
#
# Detection path: the account trail (infra/main.tf) feeds console sign-in and
# STS events to EventBridge in us-east-1; a rule matches the break-glass
# identity and publishes to an SNS topic that emails the responder.

# ---------------------------------------------------------------------------
# The break-glass IAM user (console sign-in path). No access keys and no login
# profile are created by Terraform on purpose: the password and a hardware MFA
# device are set once, by hand, in the console and then sealed. Keeping them out
# of Terraform keeps them out of state.
# ---------------------------------------------------------------------------

resource "aws_iam_user" "breakglass" {
  name = "agent-valet-breakglass"
  path = "/breakglass/"

  tags = {
    Purpose = "break-glass"
    Note    = "sealed-credentials-mfa-required"
  }
}

resource "aws_iam_user_policy_attachment" "breakglass_admin" {
  user       = aws_iam_user.breakglass.name
  policy_arn = "arn:aws:iam::aws:policy/AdministratorAccess"
}

# ---------------------------------------------------------------------------
# The break-glass role (CLI / AssumeRole path). Assumable only by the
# break-glass user, and only with MFA present. One-hour max session.
# ---------------------------------------------------------------------------

data "aws_iam_policy_document" "breakglass_trust" {
  statement {
    sid     = "BreakGlassUserWithMfa"
    effect  = "Allow"
    actions = ["sts:AssumeRole"]
    principals {
      type        = "AWS"
      identifiers = [aws_iam_user.breakglass.arn]
    }
    condition {
      test     = "Bool"
      variable = "aws:MultiFactorAuthPresent"
      values   = ["true"]
    }
  }
}

resource "aws_iam_role" "breakglass" {
  name                 = "agent-valet-breakglass"
  path                 = "/breakglass/"
  description          = "Break-glass admin role. Assumable only by the break-glass user, MFA required. Every assumption alerts."
  assume_role_policy   = data.aws_iam_policy_document.breakglass_trust.json
  max_session_duration = 3600
}

resource "aws_iam_role_policy_attachment" "breakglass_admin" {
  role       = aws_iam_role.breakglass.name
  policy_arn = "arn:aws:iam::aws:policy/AdministratorAccess"
}

# ---------------------------------------------------------------------------
# Alert channel: SNS topic -> email. The subscription must be confirmed from
# the inbox after apply (AWS sends a confirmation link).
# ---------------------------------------------------------------------------

resource "aws_sns_topic" "breakglass_alerts" {
  name = "agent-valet-breakglass-alerts"
}

resource "aws_sns_topic_subscription" "breakglass_email" {
  topic_arn = aws_sns_topic.breakglass_alerts.arn
  protocol  = "email"
  endpoint  = var.alert_email
}

data "aws_iam_policy_document" "breakglass_sns" {
  statement {
    sid     = "AllowEventBridgePublish"
    effect  = "Allow"
    actions = ["sns:Publish"]
    principals {
      type        = "Service"
      identifiers = ["events.amazonaws.com"]
    }
    resources = [aws_sns_topic.breakglass_alerts.arn]
  }
}

resource "aws_sns_topic_policy" "breakglass" {
  arn    = aws_sns_topic.breakglass_alerts.arn
  policy = data.aws_iam_policy_document.breakglass_sns.json
}

# ---------------------------------------------------------------------------
# EventBridge rule: fire on either a console sign-in by the break-glass user or
# an AssumeRole of the break-glass role. Console sign-in events are global and
# land in us-east-1, so this stack must be applied there (the default region).
# ---------------------------------------------------------------------------

resource "aws_cloudwatch_event_rule" "breakglass" {
  name        = "agent-valet-breakglass-access"
  description = "Break-glass identity used: console sign-in by the user, or AssumeRole of the role."

  event_pattern = jsonencode({
    "$or" = [
      {
        "source"      = ["aws.signin"]
        "detail-type" = ["AWS Console Sign In via CloudTrail"]
        "detail" = {
          "userIdentity" = {
            "arn" = [aws_iam_user.breakglass.arn]
          }
        }
      },
      {
        "source"      = ["aws.sts"]
        "detail-type" = ["AWS API Call via CloudTrail"]
        "detail" = {
          "eventName" = ["AssumeRole"]
          "requestParameters" = {
            "roleArn" = [aws_iam_role.breakglass.arn]
          }
        }
      }
    ]
  })
}

resource "aws_cloudwatch_event_target" "breakglass_sns" {
  rule      = aws_cloudwatch_event_rule.breakglass.name
  target_id = "breakglass-sns"
  arn       = aws_sns_topic.breakglass_alerts.arn

  # Turn the raw event into a one-line alert. Missing paths (for example roleArn
  # on a console sign-in) are simply omitted from the message.
  input_transformer {
    input_paths = {
      account = "$.account"
      region  = "$.region"
      time    = "$.time"
      event   = "$.detail.eventName"
      arn     = "$.detail.userIdentity.arn"
      ip      = "$.detail.sourceIPAddress"
    }
    input_template = "\"BREAK-GLASS ACCESS: <event> by <arn> from <ip> in account <account> (<region>) at <time>. If this was not a sanctioned break-glass event, treat it as a compromise and investigate immediately.\""
  }
}
