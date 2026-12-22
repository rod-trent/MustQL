resource "aws_s3_bucket_acl" "public" {
  acl = "public-read"
}

resource "aws_security_group" "open" {
  cidr_blocks = ["0.0.0.0/0"]
}
