# Definitions for OpenTofu or Terraform. They declare no provider credentials and no
# state backend: the operator supplies both.
terraform {
  required_version = ">= 1.8"

  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = ">= 6.0"
    }
  }
}
