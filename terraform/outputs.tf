output "security_alerts_sns_arn" {
  description = "SNS topic ARN for security alerts"
  value       = aws_sns_topic.security_alerts.arn
}

output "cloudtrail_bucket" {
  description = "S3 bucket storing CloudTrail logs"
  value       = module.cloudtrail.bucket_name
}

output "guardduty_detector_id" {
  description = "GuardDuty detector ID"
  value       = module.guardduty.detector_id
}

output "config_recorder_name" {
  description = "AWS Config recorder name"
  value       = module.config.recorder_name
}
