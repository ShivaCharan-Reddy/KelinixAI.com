resource "aws_instance" "batch" {
  ami           = "ami-0123456789abcdef0"
  instance_type = "m5.2xlarge"

  root_block_device {
    volume_type = "gp2"
    volume_size = 200
  }

  tags = {
    Name        = "nightly-batch"
    Environment = var.environment
  }
}

resource "aws_ebs_volume" "scratch" {
  availability_zone = "us-east-1a"
  size              = 500
  type              = "gp2"
}

resource "aws_nat_gateway" "main" {
  allocation_id = "eipalloc-0123456789abcdef0"
  subnet_id     = "subnet-0123456789abcdef0"
}

resource "aws_autoscaling_group" "web" {
  name             = "web"
  min_size         = 2
  max_size         = 200
  desired_capacity = 2
}

resource "databricks_cluster" "analytics" {
  cluster_name            = "analytics"
  spark_version           = "15.4.x-scala2.12"
  node_type_id            = "m5.xlarge"
  autotermination_minutes = 0
  autoscale {
    min_workers = 2
    max_workers = 8
  }
}
