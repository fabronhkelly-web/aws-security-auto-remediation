data "aws_caller_identity" "current" {}

locals {
  account_id = data.aws_caller_identity.current.account_id
  trail_name = "security-lab-trail"
}

# ===================== Audit trail (AU-2, AU-12) =====================
resource "aws_s3_bucket" "trail" {
  bucket        = "${var.name_prefix}-cloudtrail-${local.account_id}"
  force_destroy = true
}

resource "aws_s3_bucket_public_access_block" "trail" {
  bucket                  = aws_s3_bucket.trail.id
  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}

resource "aws_s3_bucket_policy" "trail" {
  bucket = aws_s3_bucket.trail.id
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Sid       = "CloudTrailAclCheck"
        Effect    = "Allow"
        Principal = { Service = "cloudtrail.amazonaws.com" }
        Action    = "s3:GetBucketAcl"
        Resource  = aws_s3_bucket.trail.arn
      },
      {
        Sid       = "CloudTrailWrite"
        Effect    = "Allow"
        Principal = { Service = "cloudtrail.amazonaws.com" }
        Action    = "s3:PutObject"
        Resource  = "${aws_s3_bucket.trail.arn}/AWSLogs/${local.account_id}/*"
        Condition = { StringEquals = { "s3:x-amz-acl" = "bucket-owner-full-control" } }
      }
    ]
  })
}

resource "aws_cloudtrail" "lab" {
  name                          = local.trail_name
  s3_bucket_name                = aws_s3_bucket.trail.id
  include_global_service_events = true
  is_multi_region_trail         = true
  enable_log_file_validation    = true # tamper evidence (AU-9)
  depends_on                    = [aws_s3_bucket_policy.trail]
}

# ===================== Alerts and the remediation log =====================
resource "aws_sns_topic" "alerts" {
  name = "${var.name_prefix}-security-alerts"
}

resource "aws_sns_topic_policy" "alerts" {
  arn = aws_sns_topic.alerts.arn
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Sid       = "AllowEventBridge"
      Effect    = "Allow"
      Principal = { Service = "events.amazonaws.com" }
      Action    = "sns:Publish"
      Resource  = aws_sns_topic.alerts.arn
    }]
  })
}

resource "aws_sns_topic_subscription" "email" {
  topic_arn = aws_sns_topic.alerts.arn
  protocol  = "email"
  endpoint  = var.alert_email
}

# Every automatic fix is recorded here: who did what, when, and what the robot changed
resource "aws_dynamodb_table" "log" {
  name         = "remediation-log"
  billing_mode = "PAY_PER_REQUEST"
  hash_key     = "id"
  attribute {
    name = "id"
    type = "S"
  }
  point_in_time_recovery {
    enabled = true
  }
}

# ===================== The remediation Lambda =====================
data "archive_file" "lambda" {
  type        = "zip"
  source_file = "${path.module}/../lambda/remediate.py"
  output_path = "${path.module}/remediate.zip"
}

resource "aws_iam_role" "lambda" {
  name = "${var.name_prefix}-auto-remediation"
  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      Principal = { Service = "lambda.amazonaws.com" }
      Action    = "sts:AssumeRole"
    }]
  })
}

resource "aws_iam_role_policy_attachment" "lambda_logs" {
  role       = aws_iam_role.lambda.name
  policy_arn = "arn:aws:iam::aws:policy/service-role/AWSLambdaBasicExecutionRole"
}

# Least privilege: exactly the calls needed to undo the three risky changes, plus logging the fix
resource "aws_iam_role_policy" "lambda" {
  name = "remediate-only"
  role = aws_iam_role.lambda.id
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Effect   = "Allow"
        Action   = ["ec2:DescribeSecurityGroups", "ec2:RevokeSecurityGroupIngress"]
        Resource = "*"
      },
      {
        Effect   = "Allow"
        Action   = ["s3:PutBucketPublicAccessBlock", "s3:GetBucketPublicAccessBlock"]
        Resource = "*"
      },
      {
        Effect   = "Allow"
        Action   = ["cloudtrail:StartLogging", "cloudtrail:GetTrailStatus", "cloudtrail:LookupEvents"]
        Resource = "*"
      },
      {
        Effect   = "Allow"
        Action   = "sns:Publish"
        Resource = aws_sns_topic.alerts.arn
      },
      {
        Effect   = "Allow"
        Action   = "dynamodb:PutItem"
        Resource = aws_dynamodb_table.log.arn
      }
    ]
  })
}

resource "aws_cloudwatch_log_group" "lambda" {
  name              = "/aws/lambda/${var.name_prefix}-auto-remediate"
  retention_in_days = 14
}

resource "aws_lambda_function" "remediate" {
  function_name    = "${var.name_prefix}-auto-remediate"
  role             = aws_iam_role.lambda.arn
  runtime          = "python3.12"
  handler          = "remediate.handler"
  filename         = data.archive_file.lambda.output_path
  source_code_hash = data.archive_file.lambda.output_base64sha256
  timeout          = 30
  environment {
    variables = {
      TABLE      = aws_dynamodb_table.log.name
      TOPIC_ARN  = aws_sns_topic.alerts.arn
      TRAIL_NAME = local.trail_name
    }
  }
  depends_on = [aws_cloudwatch_log_group.lambda]
}

# ===================== Detection: CloudTrail API calls -> EventBridge -> Lambda =====================
resource "aws_cloudwatch_event_rule" "risky_changes" {
  name        = "${var.name_prefix}-risky-changes"
  description = "SG opened to the world, S3 Block Public Access removed / bucket made public, CloudTrail stopped"
  event_pattern = jsonencode({
    "detail-type" = ["AWS API Call via CloudTrail"]
    source        = ["aws.ec2", "aws.s3", "aws.cloudtrail"]
    detail = {
      eventName = [
        "AuthorizeSecurityGroupIngress",
        "DeleteBucketPublicAccessBlock",
        "PutBucketPolicy",
        "PutBucketAcl",
        "StopLogging"
      ]
    }
  })
}

resource "aws_cloudwatch_event_target" "lambda" {
  rule = aws_cloudwatch_event_rule.risky_changes.name
  arn  = aws_lambda_function.remediate.arn
}

resource "aws_lambda_permission" "events" {
  statement_id  = "AllowEventBridge"
  action        = "lambda:InvokeFunction"
  function_name = aws_lambda_function.remediate.function_name
  principal     = "events.amazonaws.com"
  source_arn    = aws_cloudwatch_event_rule.risky_changes.arn
}

# ===================== Backup detection: scheduled trail watchdog =====================
# Found in testing: when the account's only trail is stopped, the StopLogging event is recorded in
# CloudTrail Event history but never reaches EventBridge, so the rule above cannot catch it.
# This schedule runs the same Lambda every 5 minutes to check the trail directly (defense in depth).
resource "aws_cloudwatch_event_rule" "trail_watchdog" {
  name                = "${var.name_prefix}-trail-watchdog"
  description         = "Every 5 minutes: restart CloudTrail if it is not logging"
  schedule_expression = "rate(5 minutes)"
}

resource "aws_cloudwatch_event_target" "trail_watchdog" {
  rule = aws_cloudwatch_event_rule.trail_watchdog.name
  arn  = aws_lambda_function.remediate.arn
}

resource "aws_lambda_permission" "watchdog" {
  statement_id  = "AllowTrailWatchdog"
  action        = "lambda:InvokeFunction"
  function_name = aws_lambda_function.remediate.function_name
  principal     = "events.amazonaws.com"
  source_arn    = aws_cloudwatch_event_rule.trail_watchdog.arn
}

# ===================== Threat detection: GuardDuty High findings -> email (SI-4) =====================
resource "aws_guardduty_detector" "main" {
  count  = var.enable_guardduty ? 1 : 0
  enable = true
}

resource "aws_cloudwatch_event_rule" "guardduty_high" {
  name        = "${var.name_prefix}-guardduty-high"
  description = "GuardDuty findings with severity 7 or higher"
  event_pattern = jsonencode({
    source        = ["aws.guardduty"]
    "detail-type" = ["GuardDuty Finding"]
    detail        = { severity = [{ numeric = [">=", 7] }] }
  })
}

resource "aws_cloudwatch_event_target" "guardduty_email" {
  rule = aws_cloudwatch_event_rule.guardduty_high.name
  arn  = aws_sns_topic.alerts.arn
  input_transformer {
    input_paths = {
      severity = "$.detail.severity"
      type     = "$.detail.type"
      title    = "$.detail.title"
      region   = "$.region"
    }
    input_template = "\"GuardDuty HIGH finding (severity <severity>) in <region>: <type> - <title>\""
  }
}
