import unittest

from iam_pathfinder.graph import IAMAttackGraph
from iam_pathfinder.parser import load_environment_from_json


class TestIAMAttackGraph(unittest.TestCase):
    def test_multi_hop_privilege_escalation_chain(self):
        """
        Verify BFS multi-hop privilege-escalation detection across a realistic AWS scenario:
        1. 'intern' user can assume 'ci-builder' role via sts:AssumeRole
        2. 'ci-builder' role holds iam:PassRole + lambda:CreateFunction
        3. 'ProdAdminRole' trusts lambda.amazonaws.com and has AdministratorAccess
        4. 'readonly-auditor' has only s3:GetObject and must NOT appear in escalation findings
        """
        env_data = {
            "policies": [
                {
                    "arn": "arn:aws:iam::aws:policy/AdministratorAccess",
                    "document": {
                        "Statement": [{"Effect": "Allow", "Action": "*", "Resource": "*"}]
                    },
                }
            ],
            "users": [
                {
                    # Low-privileged user who can assume the CI role
                    "arn": "arn:aws:iam::123456789012:user/intern",
                    "name": "intern",
                    "inline_policies": [
                        {
                            "name": "assume-ci",
                            "document": {
                                "Statement": [
                                    {
                                        "Effect": "Allow",
                                        "Action": "sts:AssumeRole",
                                        "Resource": "arn:aws:iam::123456789012:role/ci-builder",
                                    }
                                ]
                            },
                        }
                    ],
                },
                {
                    # Benign user with read-only S3 access (control case: no escalation path)
                    "arn": "arn:aws:iam::123456789012:user/readonly-auditor",
                    "name": "readonly-auditor",
                    "inline_policies": [
                        {
                            "name": "s3-read",
                            "document": {
                                "Statement": [
                                    {
                                        "Effect": "Allow",
                                        "Action": "s3:GetObject",
                                        "Resource": "*",
                                    }
                                ]
                            },
                        }
                    ],
                },
            ],
            "roles": [
                {
                    # Intermediate CI role trusted by 'intern' with Lambda + PassRole permissions
                    "arn": "arn:aws:iam::123456789012:role/ci-builder",
                    "name": "ci-builder",
                    "trust_policy": {
                        "Statement": [
                            {
                                "Effect": "Allow",
                                "Principal": {"AWS": "arn:aws:iam::123456789012:user/intern"},
                                "Action": "sts:AssumeRole",
                            }
                        ]
                    },
                    "inline_policies": [
                        {
                            "name": "deploy-lambda",
                            "document": {
                                "Statement": [
                                    {
                                        "Effect": "Allow",
                                        "Action": ["iam:PassRole", "lambda:CreateFunction"],
                                        "Resource": "*",
                                    }
                                ]
                            },
                        }
                    ],
                },
                {
                    # Privileged target role trusted by AWS Lambda with full AdministratorAccess
                    "arn": "arn:aws:iam::123456789012:role/ProdAdminRole",
                    "name": "ProdAdminRole",
                    "attached_policies": ["arn:aws:iam::aws:policy/AdministratorAccess"],
                    "trust_policy": {
                        "Statement": [
                            {
                                "Effect": "Allow",
                                "Principal": {"Service": "lambda.amazonaws.com"},
                                "Action": "sts:AssumeRole",
                            }
                        ]
                    },
                },
            ],
        }

        # Build the directed attack graph and run BFS across all non-admin principals
        env = load_environment_from_json(env_data)
        graph = IAMAttackGraph(env)
        paths = graph.find_all_escalation_paths()

        by_user = {p.start_name: p for p in paths}

        # Confirm the read-only auditor has zero escalation paths
        self.assertNotIn("readonly-auditor", by_user)
        # Confirm 'intern' is flagged with a 3-hop path to AdministratorAccess
        self.assertIn("intern", by_user)

        intern_path = by_user["intern"]
        # Hop 1: intern -> ci-builder (STS_ASSUME_ROLE)
        # Hop 2: ci-builder -> ProdAdminRole (PASSROLE_LAMBDA_HIJACK)
        # Hop 3: ProdAdminRole -> AdministratorAccess (DIRECT_ADMIN_POLICY)
        self.assertEqual(intern_path.hop_count, 3)
        self.assertEqual(intern_path.hops[0].technique, "STS_ASSUME_ROLE")
        self.assertEqual(intern_path.hops[1].technique, "PASSROLE_LAMBDA_HIJACK")


if __name__ == "__main__":
    unittest.main()