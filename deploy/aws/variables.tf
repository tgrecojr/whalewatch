variable "namespace" {
  description = "The Kubernetes namespace whalewatch runs in."
  type        = string
  default     = "whalewatch"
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
  description = "How many days a job's result is kept (WHALEWATCH_RETENTION). An SBOM is kept a day longer."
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
