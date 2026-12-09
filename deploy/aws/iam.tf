# @spec DEPLOY-AWS-001, DEPLOY-AWS-002, DEPLOY-AWS-003
# One role for each program's ServiceAccount, assumable by that ServiceAccount only,
# with exactly the access its program needs (policies/).
locals {
  policy_vars = {
    sbom_bucket     = aws_s3_bucket.sboms.bucket
    snapshot_bucket = aws_s3_bucket.snapshots.bucket
  }
}

resource "aws_iam_role" "api" {
  name = "whalewatch-api"
  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      Action    = "sts:AssumeRoleWithWebIdentity"
      Principal = { Federated = var.oidc_provider_arn }
      Condition = {
        StringEquals = {
          "${var.oidc_provider_host}:aud" = "sts.amazonaws.com"
          "${var.oidc_provider_host}:sub" = "system:serviceaccount:${var.namespace}:whalewatch-api"
        }
      }
    }]
  })
}

resource "aws_iam_role_policy" "api" {
  name   = "whalewatch-api"
  role   = aws_iam_role.api.id
  policy = templatefile("${path.module}/policies/api.json", local.policy_vars)
}

resource "aws_iam_role" "worker" {
  name = "whalewatch-worker"
  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      Action    = "sts:AssumeRoleWithWebIdentity"
      Principal = { Federated = var.oidc_provider_arn }
      Condition = {
        StringEquals = {
          "${var.oidc_provider_host}:aud" = "sts.amazonaws.com"
          "${var.oidc_provider_host}:sub" = "system:serviceaccount:${var.namespace}:whalewatch-worker"
        }
      }
    }]
  })
}

resource "aws_iam_role_policy" "worker" {
  name   = "whalewatch-worker"
  role   = aws_iam_role.worker.id
  policy = templatefile("${path.module}/policies/worker.json", local.policy_vars)
}

resource "aws_iam_role" "dbsync" {
  name = "whalewatch-dbsync"
  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      Action    = "sts:AssumeRoleWithWebIdentity"
      Principal = { Federated = var.oidc_provider_arn }
      Condition = {
        StringEquals = {
          "${var.oidc_provider_host}:aud" = "sts.amazonaws.com"
          "${var.oidc_provider_host}:sub" = "system:serviceaccount:${var.namespace}:whalewatch-dbsync"
        }
      }
    }]
  })
}

resource "aws_iam_role_policy" "dbsync" {
  name   = "whalewatch-dbsync"
  role   = aws_iam_role.dbsync.id
  policy = templatefile("${path.module}/policies/dbsync.json", local.policy_vars)
}

resource "aws_iam_role" "dbupdater" {
  name = "whalewatch-dbupdater"
  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      Action    = "sts:AssumeRoleWithWebIdentity"
      Principal = { Federated = var.oidc_provider_arn }
      Condition = {
        StringEquals = {
          "${var.oidc_provider_host}:aud" = "sts.amazonaws.com"
          "${var.oidc_provider_host}:sub" = "system:serviceaccount:${var.namespace}:whalewatch-dbupdater"
        }
      }
    }]
  })
}

resource "aws_iam_role_policy" "dbupdater" {
  name   = "whalewatch-dbupdater"
  role   = aws_iam_role.dbupdater.id
  policy = templatefile("${path.module}/policies/dbupdater.json", local.policy_vars)
}
