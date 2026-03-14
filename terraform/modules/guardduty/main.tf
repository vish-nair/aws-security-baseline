################################################################################
# GuardDuty Detector
################################################################################

resource "aws_guardduty_detector" "main" {
  enable = true

  datasources {
    s3_logs { enable = true }
    kubernetes {
      audit_logs { enable = true }
    }
    malware_protection {
      scan_ec2_instance_with_findings {
        ebs_volumes { enable = true }
      }
    }
  }

  finding_publishing_frequency = "SIX_HOURS"
}

################################################################################
# EventBridge rule — HIGH/CRITICAL findings → SNS
################################################################################

resource "aws_cloudwatch_event_rule" "guardduty_findings" {
  name        = "aws-security-baseline-guardduty-high"
  description = "Forward HIGH and CRITICAL GuardDuty findings to SNS"

  event_pattern = jsonencode({
    source      = ["aws.guardduty"]
    detail-type = ["GuardDuty Finding"]
    detail = {
      severity = [{ numeric = [">=", 7] }] # 7.0+ = HIGH, 9.0+ = CRITICAL
    }
  })
}

resource "aws_cloudwatch_event_target" "guardduty_sns" {
  rule      = aws_cloudwatch_event_rule.guardduty_findings.name
  target_id = "SendToSNS"
  arn       = var.sns_topic_arn

  input_transformer {
    input_paths = {
      severity    = "$.detail.severity"
      type        = "$.detail.type"
      region      = "$.region"
      account     = "$.account"
      description = "$.detail.description"
      resource    = "$.detail.resource.resourceType"
    }
    input_template = <<-EOT
      "GuardDuty Finding"
      "Severity: <severity> | Type: <type>"
      "Account: <account> | Region: <region>"
      "Resource: <resource>"
      "Description: <description>"
      "Console: https://console.aws.amazon.com/guardduty/home#/findings"
    EOT
  }
}

resource "aws_sns_topic_policy" "allow_guardduty" {
  arn    = var.sns_topic_arn
  policy = data.aws_iam_policy_document.sns_allow_events.json
}

data "aws_iam_policy_document" "sns_allow_events" {
  statement {
    sid    = "AllowEventBridgePublish"
    effect = "Allow"
    principals {
      type        = "Service"
      identifiers = ["events.amazonaws.com"]
    }
    actions   = ["sns:Publish"]
    resources = [var.sns_topic_arn]
  }
}
