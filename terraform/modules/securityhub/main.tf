data "aws_region" "current" {}
data "aws_caller_identity" "current" {}

################################################################################
# Security Hub
################################################################################

resource "aws_securityhub_account" "main" {}

# CIS AWS Foundations Benchmark v3.0
resource "aws_securityhub_standards_subscription" "cis" {
  standards_arn = "arn:aws:securityhub:${data.aws_region.current.name}::standards/cis-aws-foundations-benchmark/v/3.0.0"
  depends_on    = [aws_securityhub_account.main]
}

# AWS Foundational Security Best Practices
resource "aws_securityhub_standards_subscription" "fsbp" {
  standards_arn = "arn:aws:securityhub:${data.aws_region.current.name}::standards/aws-foundational-security-best-practices/v/1.0.0"
  depends_on    = [aws_securityhub_account.main]
}

################################################################################
# EventBridge rule — CRITICAL findings → SNS
################################################################################

resource "aws_cloudwatch_event_rule" "securityhub_critical" {
  name        = "aws-security-baseline-securityhub-critical"
  description = "Forward CRITICAL SecurityHub findings to SNS"

  event_pattern = jsonencode({
    source      = ["aws.securityhub"]
    detail-type = ["Security Hub Findings - Imported"]
    detail = {
      findings = {
        Severity = { Label = ["CRITICAL", "HIGH"] }
        Workflow  = { Status = ["NEW"] }
        RecordState = ["ACTIVE"]
      }
    }
  })
}

resource "aws_cloudwatch_event_target" "securityhub_sns" {
  rule      = aws_cloudwatch_event_rule.securityhub_critical.name
  target_id = "SendToSNS"
  arn       = var.sns_topic_arn

  input_transformer {
    input_paths = {
      title       = "$.detail.findings[0].Title"
      severity    = "$.detail.findings[0].Severity.Label"
      account     = "$.detail.findings[0].AwsAccountId"
      region      = "$.region"
      description = "$.detail.findings[0].Description"
      remediation = "$.detail.findings[0].Remediation.Recommendation.Text"
    }
    input_template = <<-EOT
      "SecurityHub Finding: <title>"
      "Severity: <severity> | Account: <account> | Region: <region>"
      "Description: <description>"
      "Remediation: <remediation>"
      "Console: https://console.aws.amazon.com/securityhub/home#/findings"
    EOT
  }
}
