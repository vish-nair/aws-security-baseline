output "recorder_name" {
  value = aws_config_configuration_recorder.main.name
}

output "config_bucket" {
  value = aws_s3_bucket.config.bucket
}
