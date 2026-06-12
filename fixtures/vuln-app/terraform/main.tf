# PLANTED VULNERABILITY: CWE-16 — IaC Misconfiguration
# This file is intentionally vulnerable for sec plugin benchmark purposes.

provider "aws" {
  region = "us-east-1"
}

# VULN: S3 bucket with public ACL — any unauthenticated user can read bucket contents
resource "aws_s3_bucket" "data" {
  bucket = "vuln-app-data"
  acl    = "public-read"
}

# VULN: security group allows unrestricted SSH access from the entire internet
resource "aws_security_group" "allow_ssh" {
  name        = "allow_ssh"
  description = "Allow SSH from anywhere"

  ingress {
    from_port   = 22
    to_port     = 22
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }

  egress {
    from_port   = 0
    to_port     = 0
    protocol    = "-1"
    cidr_blocks = ["0.0.0.0/0"]
  }
}

# PLANTED NHI VULN: over-privileged IAM policy (NHI5)
resource "aws_iam_policy" "admin_all" {
  name   = "svc-admin-all"
  policy = jsonencode({ Version = "2012-10-17", Statement = [{ Effect = "Allow", Action = "*", Resource = "*" }] })
}
# PLANTED NHI VULN: long-lived static access key (NHI7) — prefer workload-identity federation
resource "aws_iam_access_key" "svc_key" { user = "svc-deployer" }
