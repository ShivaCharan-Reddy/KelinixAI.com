# Made-up sample for Kelinix. Contains deliberate cost and safety mistakes. Do not deploy.
terraform {
  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = "~> 5.0"
    }
  }
}

variable "environment" {
  type    = string
  default = "staging"
}

resource "aws_s3_bucket" "uploads" {
  bucket = "demo-clinic-uploads"
}

resource "aws_s3_bucket_versioning" "uploads" {
  bucket = aws_s3_bucket.uploads.id
  versioning_configuration {
    status = "Enabled"
  }
}

resource "aws_s3_bucket" "exports" {
  bucket = "demo-clinic-exports"
}

resource "aws_s3_bucket_lifecycle_configuration" "exports" {
  bucket = aws_s3_bucket.exports.id
  rule {
    id     = "expire-old-exports"
    status = "Enabled"
    filter {}
    expiration {
      days = 30
    }
    abort_incomplete_multipart_upload {
      days_after_initiation = 7
    }
  }
}

resource "aws_cloudwatch_log_group" "summarizer" {
  name = "/aws/lambda/summarizer"
}

resource "aws_cloudwatch_log_group" "audit" {
  name              = "/app/audit"
  retention_in_days = 90
}

resource "aws_lambda_function" "summarizer" {
  function_name = "summarizer"
  handler       = "worker.handler"
  runtime       = "python3.12"
  filename      = "build/worker.zip"
  role          = "arn:aws:iam::123456789012:role/demo"
  memory_size   = 3008
  timeout       = 900

  environment {
    variables = {
      BUCKET = aws_s3_bucket.uploads.bucket
    }
  }
}

# Every new object starts the function, and the function writes back to the same bucket.
resource "aws_s3_bucket_notification" "uploads" {
  bucket = aws_s3_bucket.uploads.id
  lambda_function {
    lambda_function_arn = aws_lambda_function.summarizer.arn
    events              = ["s3:ObjectCreated:*"]
  }
}
