variable "delivery_frequency" {
  type    = string
  default = "TwentyFour_Hours"
}

variable "required_tags" {
  type    = list(string)
  default = ["Environment", "ManagedBy", "Project"]
}

variable "sns_topic_arn" {
  type = string
}
