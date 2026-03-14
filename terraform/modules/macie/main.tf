################################################################################
# Macie
################################################################################

resource "aws_macie2_account" "main" {
  finding_publishing_frequency = "SIX_HOURS"
  status                       = "ENABLED"
}

# Classify all S3 buckets in the account
resource "aws_macie2_classification_job" "s3_scan" {
  name       = "aws-security-baseline-s3-scan"
  job_type   = "SCHEDULED"
  job_status = "RUNNING"

  schedule_frequency {
    weekly_schedule = "MONDAY"
  }

  s3_job_definition {
    bucket_criteria {
      includes {
        and {
          simple_criterion {
            comparator = "EQ"
            key        = "S3_BUCKET_EFFECTIVE_PERMISSION"
            values     = ["PUBLIC", "NOT_PUBLIC"]
          }
        }
      }
    }
  }

  depends_on = [aws_macie2_account.main]
}

################################################################################
# EventBridge — Macie findings → SNS
################################################################################

resource "aws_cloudwatch_event_rule" "macie_findings" {
  name        = "aws-security-baseline-macie-findings"
  description = "Forward Macie HIGH/CRITICAL findings to SNS"

  event_pattern = jsonencode({
    source      = ["aws.macie"]
    detail-type = ["Macie Finding"]
    detail = {
      severity = { description = ["High", "Critical"] }
    }
  })
}

resource "aws_cloudwatch_event_target" "macie_sns" {
  rule      = aws_cloudwatch_event_rule.macie_findings.name
  target_id = "SendToSNS"
  arn       = var.sns_topic_arn

  input_transformer {
    input_paths = {
      title       = "$.detail.title"
      severity    = "$.detail.severity.description"
      bucket      = "$.detail.resourcesAffected.s3Bucket.name"
      description = "$.detail.description"
      region      = "$.region"
    }
    input_template = <<-EOT
      "Macie Finding: <title>"
      "Severity: <severity> | Region: <region>"
      "Affected Bucket: <bucket>"
      "Description: <description>"
      "Console: https://console.aws.amazon.com/macie/home#/findings"
    EOT
  }
}
