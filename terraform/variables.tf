variable "region" {
  type    = string
  default = "us-east-1"
}

variable "name_prefix" {
  type    = string
  default = "secops"
}

variable "alert_email" {
  description = "Where remediation and GuardDuty alerts are emailed (set it in terraform.tfvars, which git ignores)"
  type        = string
}

variable "enable_guardduty" {
  description = "Set false if GuardDuty is already enabled in this account/region"
  type        = bool
  default     = true
}
