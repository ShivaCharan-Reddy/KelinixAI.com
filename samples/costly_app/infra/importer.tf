# Logs of the nightly import. A setup command sets how long they are kept, not Terraform.
resource "aws_cloudwatch_log_group" "importer" {
  name = "/app/importer"

  lifecycle {
    ignore_changes = [retention_in_days]
  }
}

resource "terraform_data" "importer_retention" {
  triggers_replace = aws_cloudwatch_log_group.importer.name

  provisioner "local-exec" {
    command = "aws logs put-retention-policy --log-group-name /app/importer --retention-in-days 30"
  }
}
