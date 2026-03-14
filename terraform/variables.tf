variable "aws_region" {
  description = "Primary AWS region"
  type        = string
  default     = "us-east-1"
}

variable "alert_email" {
  description = "Email address for security alert notifications"
  type        = string
}

variable "enable_macie" {
  description = "Enable Amazon Macie for S3 PII detection (incurs additional cost)"
  type        = bool
  default     = true
}

variable "enable_auto_remediation" {
  description = "Deploy Lambda auto-remediation for critical findings"
  type        = bool
  default     = true
}

variable "cloudtrail_log_retention_days" {
  description = "Days to retain CloudTrail logs in CloudWatch"
  type        = number
  default     = 365
}

variable "config_delivery_frequency" {
  description = "How often AWS Config delivers snapshots (One_Hour, Three_Hours, Six_Hours, Twelve_Hours, TwentyFour_Hours)"
  type        = string
  default     = "TwentyFour_Hours"
}

variable "required_tags" {
  description = "Tag keys that must be present on all resources (enforced by Config rule)"
  type        = list(string)
  default     = ["Environment", "ManagedBy", "Project"]
}
