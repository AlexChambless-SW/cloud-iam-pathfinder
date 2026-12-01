import unittest

from iam_pathfinder.parser import (
    is_action_allowed,
    load_environment_from_json,
    parse_policy_document,
    parse_terraform_hcl,
)


class TestIAMParser(unittest.TestCase):
    def test_explicit_deny_overrides_wildcard_allow(self):
        doc = {
            "Version": "2012-10-17",
            "Statement": [
                {"Effect": "Allow", "Action": "iam:*", "Resource": "*"},
                {"Effect": "Deny", "Action": "iam:PassRole", "Resource": "*"},
            ],
        }
        stmts = parse_policy_document(doc, "guarded-iam")
        self.assertTrue(is_action_allowed(stmts, "iam:ListUsers"))
        self.assertFalse(is_action_allowed(stmts, "iam:PassRole"))

    def test_json_environment_and_admin_detection(self):
        snapshot = {
            "policies": [
                {
                    "arn": "arn:aws:iam::aws:policy/AdministratorAccess",
                    "document": {"Statement": [{"Effect": "Allow", "Action": "*", "Resource": "*"}]},
                },
                {
                    "arn": "arn:aws:iam::123456789012:policy/DevPolicy",
                    "document": {"Statement": [{"Effect": "Allow", "Action": ["iam:PassRole", "ec2:RunInstances"], "Resource": "*"}]},
                },
            ],
            "users": [
                {
                    "arn": "arn:aws:iam::123456789012:user/intern",
                    "name": "intern",
                    "attached_policies": ["arn:aws:iam::123456789012:policy/DevPolicy"],
                }
            ],
            "roles": [
                {
                    "arn": "arn:aws:iam::123456789012:role/ProdAdminRole",
                    "name": "ProdAdminRole",
                    "attached_policies": ["arn:aws:iam::aws:policy/AdministratorAccess"],
                    "trust_policy": {
                        "Statement": [
                            {
                                "Effect": "Allow",
                                "Principal": {"Service": "ec2.amazonaws.com"},
                                "Action": "sts:AssumeRole",
                            }
                        ]
                    },
                }
            ],
        }

        env = load_environment_from_json(snapshot)
        intern = env.principals["arn:aws:iam::123456789012:user/intern"]
        admin_role = env.principals["arn:aws:iam::123456789012:role/ProdAdminRole"]

        self.assertFalse(intern.is_admin)
        self.assertTrue(admin_role.is_admin)
        self.assertTrue(is_action_allowed(intern.statements, "iam:PassRole"))

    def test_terraform_hcl_parsing(self):
        tf = '''
        resource "aws_iam_role" "ci_runner" {
          name = "ci_runner"
          assume_role_policy = jsonencode({
            Version = "2012-10-17",
            Statement = [{
              Effect = "Allow",
              Principal = { AWS = "arn:aws:iam::123456789012:user/dev" },
              Action = "sts:AssumeRole"
            }]
          })
        }

        resource "aws_iam_role_policy" "ci_escalate" {
          name = "ci_escalate"
          role = aws_iam_role.ci_runner.id
          policy = jsonencode({
            Version = "2012-10-17",
            Statement = [{
              Effect = "Allow",
              Action = ["iam:AttachUserPolicy"],
              Resource = "*"
            }]
          })
        }
        '''
        env = parse_terraform_hcl(tf)
        role = env.principals["arn:aws:iam::123456789012:role/ci_runner"]
        self.assertTrue(is_action_allowed(role.statements, "iam:AttachUserPolicy"))


if __name__ == "__main__":
    unittest.main()