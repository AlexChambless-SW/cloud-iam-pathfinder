resource "aws_iam_role" "ci_pipeline_role" {
  name = "ci_pipeline_role"
  assume_role_policy = jsonencode({
    Version = "2012-10-17",
    Statement = [{
      Effect = "Allow",
      Principal = {
        AWS = "*"
      },
      Action = "sts:AssumeRole"
    }]
  })
}

resource "aws_iam_role_policy" "ci_unbounded_iam" {
  name = "ci_unbounded_iam"
  role = aws_iam_role.ci_pipeline_role.id
  policy = jsonencode({
    Version = "2012-10-17",
    Statement = [{
      Effect = "Allow",
      Action = ["iam:AttachRolePolicy"],
      Resource = "*"
    }]
  })
}