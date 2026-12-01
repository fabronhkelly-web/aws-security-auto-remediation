output "trail_name" {
  value = aws_cloudtrail.lab.name
}

output "lambda_name" {
  value = aws_lambda_function.remediate.function_name
}

output "sns_topic" {
  value = aws_sns_topic.alerts.arn
}

output "remediation_table" {
  value = aws_dynamodb_table.log.name
}
