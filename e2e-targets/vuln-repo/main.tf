# Intentionally misconfigured Terraform for checkov / trivy config fixture generation.
resource "aws_s3_bucket" "logs" {
  bucket = "vuln-repo-logs-example"
  acl    = "public-read"
}

resource "aws_security_group" "open" {
  name = "allow-everything"
  ingress {
    from_port   = 0
    to_port     = 65535
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }
}

resource "aws_db_instance" "db" {
  identifier          = "vuln-db"
  engine              = "postgres"
  instance_class      = "db.t3.micro"
  allocated_storage   = 20
  username            = "admin"
  password            = "SuperSecret123!"
  publicly_accessible = true
  storage_encrypted   = false
  skip_final_snapshot = true
}
