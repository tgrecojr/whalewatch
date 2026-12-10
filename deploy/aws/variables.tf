variable "namespace" {
  description = "The Kubernetes namespace whalewatch runs in."
  type        = string
  default     = "whalewatch"
}

variable "name_prefix" {
  description = "What the name of each role and policy begins with, so that two deployments can share an account."
  type        = string
  default     = "whalewatch"

  validation {
    condition     = can(regex("^[a-zA-Z0-9][a-zA-Z0-9-]{0,31}$", var.name_prefix))
    error_message = "The prefix is 1 to 32 letters, digits, and hyphens, and does not begin with a hyphen."
  }
}

variable "oidc_provider_arn" {
  description = "The ARN of the cluster's IAM OIDC provider."
  type        = string
}

variable "oidc_provider_host" {
  description = "The host and path of the cluster's OIDC issuer, without https://."
  type        = string
}

variable "sbom_bucket_name" {
  description = "The name of the bucket for SBOMs."
  type        = string
}

variable "snapshot_bucket_name" {
  description = "The name of the bucket for database snapshots. It holds nothing else, since the roles may list it."
  type        = string
}

variable "retention_days" {
  description = "How many days a job's result is kept: WHALEWATCH_RETENTION, rounded up to whole days. Keep the two equal: a shorter rule deletes an SBOM whose result still links to it. An SBOM is kept a day longer."
  type        = number
  default     = 7
}

variable "vpc_id" {
  description = "The VPC of the cluster's nodes, which gets a gateway endpoint for S3."
  type        = string
}

variable "route_table_ids" {
  description = "The route tables of the cluster's private subnets."
  type        = list(string)
}

variable "ecr_repository_arns" {
  description = "The ARNs of the ECR repositories whalewatch may scan, for a registry configuration with an ecr entry. Empty gives no role any ECR right."
  type        = list(string)
  default     = []

  validation {
    condition     = alltrue([for arn in var.ecr_repository_arns : can(regex("^arn:aws[a-z-]*:ecr:[a-z0-9-]+:[0-9]{12}:repository/.+$", arn))])
    error_message = "Each entry is the ARN of an ECR repository, or of a pattern of them, such as arn:aws:ecr:us-east-1:123456789012:repository/team/*."
  }
}
