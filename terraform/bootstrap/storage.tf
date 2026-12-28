# state: OpenTofu state for every layer. data: files the labs read and write.
locals {
  buckets = toset(["state", "data"])
}

# Bucket names are public and global. A random suffix keeps the real names out of git.
resource "random_id" "bucket_suffix" {
  byte_length = 4
}

resource "aws_s3_bucket" "this" {
  for_each = local.buckets

  bucket        = "no-way-out-${each.key}-${random_id.bucket_suffix.hex}"
  force_destroy = var.empty_buckets_on_destroy
}

resource "aws_s3_bucket_public_access_block" "this" {
  for_each = local.buckets

  bucket                  = aws_s3_bucket.this[each.key].id
  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}

resource "aws_s3_bucket_server_side_encryption_configuration" "this" {
  for_each = local.buckets

  bucket = aws_s3_bucket.this[each.key].id

  rule {
    apply_server_side_encryption_by_default {
      sse_algorithm = "AES256"
    }
  }
}

# Old versions are the undo button for a broken or deleted state file
resource "aws_s3_bucket_versioning" "this" {
  for_each = local.buckets

  bucket = aws_s3_bucket.this[each.key].id

  versioning_configuration {
    status = "Enabled"
  }
}

resource "aws_s3_bucket_lifecycle_configuration" "this" {
  for_each = local.buckets

  # Rules about old versions need versioning to be on first
  bucket = aws_s3_bucket_versioning.this[each.key].id

  rule {
    id     = "clean-up"
    status = "Enabled"

    # An empty filter means every object in the bucket
    filter {}

    noncurrent_version_expiration {
      noncurrent_days = 30
    }

    # Every released state lock leaves a delete marker behind
    expiration {
      expired_object_delete_marker = true
    }

    abort_incomplete_multipart_upload {
      days_after_initiation = 7
    }
  }
}

resource "aws_s3_bucket_policy" "tls_only" {
  for_each = local.buckets

  bucket = aws_s3_bucket.this[each.key].id

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Sid       = "DenyPlainHttp"
      Effect    = "Deny"
      Principal = "*"
      Action    = "s3:*"
      Resource  = [aws_s3_bucket.this[each.key].arn, "${aws_s3_bucket.this[each.key].arn}/*"]
      Condition = { Bool = { "aws:SecureTransport" = "false" } }
    }]
  })

  # S3 refuses overlapping changes to one bucket's access settings
  depends_on = [aws_s3_bucket_public_access_block.this]
}
