import tempfile
import unittest
from pathlib import Path

from iam_pathfinder.graph import IAMAttackGraph
from iam_pathfinder.parser import is_action_allowed, load_environment_from_json, parse_policy_document
from iam_pathfinder.remediate import generate_remediation_plan
from iam_pathfinder.visualizer import export_html_report


class TestRemediationAndVisualizer(unittest.TestCase):
    def test_remediation_patch_blocks_passrole_escalation_and_renders_html(self):
        """
        Verify that:
        1. Generated remediation patches actually block the flagged escalation primitive
           when evaluated by our IAM policy engine.
        2. The HTML visualizer exports a valid, non-empty interactive graph report.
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
                    "arn": "arn:aws:iam::123456789012:user/dev-deployer",
                    "name": "dev-deployer",
                    "inline_policies": [
                        {
                            "name": "lambda-deploy",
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
                }
            ],
            "roles": [
                {
                    "arn": "arn:aws:iam::123456789012:role/AdminLambdaRole",
                    "name": "AdminLambdaRole",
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
                }
            ],
        }

        env = load_environment_from_json(env_data)
        graph = IAMAttackGraph(env)
        paths = graph.find_all_escalation_paths()
        self.assertEqual(len(paths), 1)

        # Generate automated remediation patches
        patches = generate_remediation_plan(paths)
        self.assertEqual(len(patches), 1)
        self.assertEqual(patches[0].technique, "PASSROLE_LAMBDA_HIJACK")

        # Apply the generated Deny patch to dev-deployer and re-verify that escalation is blocked
        dev = env.principals["arn:aws:iam::123456789012:user/dev-deployer"]
        dev.statements.extend(parse_policy_document(patches[0].policy_document, "remediation-guardrail"))
        self.assertFalse(
            is_action_allowed(
                dev.statements,
                "iam:PassRole",
                "arn:aws:iam::123456789012:role/AdminLambdaRole",
            )
        )

        # Verify interactive HTML report generation
        with tempfile.TemporaryDirectory() as tmpdir:
            out_file = export_html_report(graph, paths, patches, Path(tmpdir) / "report.html")
            html_text = out_file.read_text(encoding="utf-8")
            self.assertIn("PASSROLE_LAMBDA_HIJACK", html_text)
            self.assertIn("dev-deployer", html_text)


if __name__ == "__main__":
    unittest.main()