################################################################################
# SNS — Security Alerts
################################################################################

resource "aws_sns_topic" "security_alerts" {
  name              = "aws-security-baseline-alerts"
  kms_master_key_id = "alias/aws/sns"
}

resource "aws_sns_topic_subscription" "email" {
  topic_arn = aws_sns_topic.security_alerts.arn
  protocol  = "email"
  endpoint  = var.alert_email
}

################################################################################
# Modules
################################################################################

module "cloudtrail" {
  source = "./modules/cloudtrail"

  log_retention_days = var.cloudtrail_log_retention_days
}

module "guardduty" {
  source = "./modules/guardduty"

  sns_topic_arn = aws_sns_topic.security_alerts.arn
}

module "securityhub" {
  source = "./modules/securityhub"

  sns_topic_arn = aws_sns_topic.security_alerts.arn

  depends_on = [module.guardduty]
}

module "config" {
  source = "./modules/config"

  delivery_frequency = var.config_delivery_frequency
  required_tags      = var.required_tags
  sns_topic_arn      = aws_sns_topic.security_alerts.arn
}

module "macie" {
  source = "./modules/macie"
  count  = var.enable_macie ? 1 : 0

  sns_topic_arn = aws_sns_topic.security_alerts.arn
}

module "remediation" {
  source = "./modules/remediation"
  count  = var.enable_auto_remediation ? 1 : 0

  sns_topic_arn = aws_sns_topic.security_alerts.arn

  depends_on = [module.securityhub]
}
