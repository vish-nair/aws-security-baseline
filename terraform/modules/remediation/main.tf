data "aws_caller_identity" "current" {}
data "aws_region" "current" {}

################################################################################
# Lambda deployment package
################################################################################

data "archive_file" "remediation" {
  type        = "zip"
  source_dir  = "${path.root}/../../functions/remediation"
  output_path = "${path.module}/remediation.zip"
}

################################################################################
# IAM Role
################################################################################

resource "aws_iam_role" "remediation" {
  name = "aws-security-baseline-remediation"
  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      Principal = { Service = "lambda.amazonaws.com" }
      Action    = "sts:AssumeRole"
    }]
  })
}

resource "aws_iam_role_policy_attachment" "basic_execution" {
  role       = aws_iam_role.remediation.name
  policy_arn = "arn:aws:iam::aws:policy/service-role/AWSLambdaBasicExecutionRole"
}

resource "aws_iam_role_policy" "remediation" {
  role = aws_iam_role.remediation.id
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Sid    = "IAMKeyRemediation"
        Effect = "Allow"
        Action = [
          "iam:UpdateAccessKey",
          "iam:PutUserPolicy",
          "iam:ListAccessKeys",
        ]
        Resource = "arn:aws:iam::${data.aws_caller_identity.current.account_id}:user/*"
      },
      {
        Sid    = "S3PublicAccessBlock"
        Effect = "Allow"
        Action = ["s3:PutBucketPublicAccessBlock"]
        Resource = "arn:aws:s3:::*"
      },
      {
        Sid    = "SGRemediation"
        Effect = "Allow"
        Action = [
          "ec2:DescribeSecurityGroups",
          "ec2:RevokeSecurityGroupIngress",
        ]
        Resource = "*"
      },
      {
        Sid      = "SNSNotify"
        Effect   = "Allow"
        Action   = ["sns:Publish"]
        Resource = var.sns_topic_arn
      },
    ]
  })
}

################################################################################
# Lambda Function
################################################################################

resource "aws_cloudwatch_log_group" "remediation" {
  name              = "/aws/lambda/aws-security-baseline-remediation"
  retention_in_days = 90
}

resource "aws_lambda_function" "remediation" {
  function_name    = "aws-security-baseline-remediation"
  description      = "Auto-remediates SecurityHub findings (IAM key quarantine, S3 public block, SG SSH revoke)"
  role             = aws_iam_role.remediation.arn
  filename         = data.archive_file.remediation.output_path
  source_code_hash = data.archive_file.remediation.output_base64sha256
  handler          = "handler.handler"
  runtime          = "python3.12"
  timeout          = 60
  memory_size      = 256

  environment {
    variables = {
      SNS_TOPIC_ARN = var.sns_topic_arn
    }
  }

  logging_config {
    log_format = "JSON"
    log_group  = aws_cloudwatch_log_group.remediation.name
  }

  depends_on = [aws_cloudwatch_log_group.remediation]
}

################################################################################
# EventBridge rule — SecurityHub CRITICAL findings → Lambda
################################################################################

resource "aws_cloudwatch_event_rule" "securityhub_remediate" {
  name        = "aws-security-baseline-auto-remediate"
  description = "Trigger auto-remediation Lambda on CRITICAL SecurityHub findings"

  event_pattern = jsonencode({
    source      = ["aws.securityhub"]
    detail-type = ["Security Hub Findings - Imported"]
    detail = {
      findings = {
        Severity    = { Label = ["CRITICAL"] }
        Workflow    = { Status = ["NEW"] }
        RecordState = ["ACTIVE"]
      }
    }
  })
}

resource "aws_cloudwatch_event_target" "remediation_lambda" {
  rule      = aws_cloudwatch_event_rule.securityhub_remediate.name
  target_id = "RemediationLambda"
  arn       = aws_lambda_function.remediation.arn
}

resource "aws_lambda_permission" "allow_eventbridge" {
  statement_id  = "AllowEventBridgeInvoke"
  action        = "lambda:InvokeFunction"
  function_name = aws_lambda_function.remediation.function_name
  principal     = "events.amazonaws.com"
  source_arn    = aws_cloudwatch_event_rule.securityhub_remediate.arn
}
