# Cloud IAM Privilege-Escalation Graph Analyzer & Remediator (`cloud-iam-pathfinder`)

A Python-based Cloud Infrastructure Entitlement Management (CIEM) and Infrastructure-as-Code (IaC) security analyzer that models AWS IAM policies and Terraform HCL templates as a **directed attack graph** to uncover multi-hop privilege-escalation chains and synthesize least-privilege remediation patches.

## Key Capabilities
* **AWS IAM & Terraform HCL Policy Engine (`iam_pathfinder/parser.py`):** Evaluates wildcard permissions (`iam:*`, `fnmatch`), explicit `Deny` precedence over `Allow`, `AssumeRolePolicyDocument` trust relationships, and balanced-brace Terraform `jsonencode()` blocks.
* **Directed Attack Graph & BFS Pathfinding (`iam_pathfinder/graph.py`):** Maps principals and escalation primitives (`sts:AssumeRole`, `iam:PassRole` + Lambda/EC2 execution hijacks, `iam:AttachUserPolicy`/`PutRolePolicy` mutations, `iam:UpdateAssumeRolePolicy` trust takeovers, and credential minting) and runs Breadth-First Search to find shortest paths to `AdministratorAccess`.
* **Automated Least-Privilege Remediation (`iam_pathfinder/remediate.py`):** Generates copy-pasteable AWS IAM JSON guardrail policies (`iam:PassedToService`, `aws:MultiFactorAuthPresent`, and `ArnEquals` conditions) to sever escalation chains.
* **Interactive HTML/SVG Visualizer (`iam_pathfinder/visualizer.py`):** Exports a zero-dependency interactive graph report (`attack_graph.html`) and supports CI/CD gating (`--fail-on-findings`).

## Quick Start

```bash
# Run unit tests
python3 -m unittest discover -v -s tests

# Scan a multi-hop AWS IAM JSON snapshot and generate an interactive HTML graph
python3 -m iam_pathfinder.cli examples/aws_enterprise_iam.json --html attack_graph.html

# Scan a Terraform IaC file
python3 -m iam_pathfinder.cli examples/vulnerable_iac.tf --html tf_graph.html