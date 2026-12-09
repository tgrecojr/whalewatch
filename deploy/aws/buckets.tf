# @spec DEPLOY-AWS-004, DEPLOY-AWS-005, DEPLOY-AWS-007
resource "aws_s3_bucket" "sboms" {
  bucket = var.sbom_bucket_name
}

resource "aws_s3_bucket" "snapshots" {
  bucket = var.snapshot_bucket_name
}

resource "aws_s3_bucket_public_access_block" "sboms" {
  bucket = aws_s3_bucket.sboms.id

  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}

resource "aws_s3_bucket_public_access_block" "snapshots" {
  bucket = aws_s3_bucket.snapshots.id

  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}

resource "aws_s3_bucket_server_side_encryption_configuration" "sboms" {
  bucket = aws_s3_bucket.sboms.id

  rule {
    apply_server_side_encryption_by_default {
      sse_algorithm = "AES256"
    }
  }
}

resource "aws_s3_bucket_server_side_encryption_configuration" "snapshots" {
  bucket = aws_s3_bucket.snapshots.id

  rule {
    apply_server_side_encryption_by_default {
      sse_algorithm = "AES256"
    }
  }
}

# A result is kept for the retention, and the API links to its SBOM until then, so
# the SBOM is kept a day longer.
resource "aws_s3_bucket_lifecycle_configuration" "sboms" {
  bucket = aws_s3_bucket.sboms.id

  rule {
    id     = "expire-sboms"
    status = "Enabled"

    filter {}

    expiration {
      days = var.retention_days + 1
    }

    abort_incomplete_multipart_upload {
      days_after_initiation = 1
    }
  }
}

# The updater removes snapshots itself, so nothing here expires. Only an upload that a
# killed updater left unfinished, which holds storage, is aborted.
resource "aws_s3_bucket_lifecycle_configuration" "snapshots" {
  bucket = aws_s3_bucket.snapshots.id

  rule {
    id     = "abort-unfinished-uploads"
    status = "Enabled"

    filter {}

    abort_incomplete_multipart_upload {
      days_after_initiation = 1
    }
  }
}
