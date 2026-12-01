from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from iam_pathfinder.graph import IAMAttackGraph
from iam_pathfinder.parser import load_file
from iam_pathfinder.remediate import generate_remediation_plan
from iam_pathfinder.visualizer import export_html_report


def build_arg_parser() -> argparse.ArgumentParser:
    """Configure CLI flags for scanning IAM JSON snapshots or Terraform HCL files."""
    parser = argparse.ArgumentParser(
        prog="iam-pathfinder",
        description="Cloud IAM Privilege-Escalation Graph Analyzer & Least-Privilege Remediator",
    )
    parser.add_argument(
        "target",
        help="Path to an AWS IAM JSON snapshot (.json) or Terraform IaC file (.tf)",
    )
    parser.add_argument(
        "--html",
        default="attack_graph.html",
        help="Output path for the interactive HTML attack-graph report (default: attack_graph.html)",
    )
    parser.add_argument(
        "--json-out",
        default="",
        help="Optional path to export machine-readable JSON findings and remediation patches",
    )
    parser.add_argument(
        "--fail-on-findings",
        action="store_true",
        help="Exit with code 1 if any privilege-escalation paths are detected (useful for CI/CD gates)",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    """Execute end-to-end IAM parsing, directed graph construction, BFS traversal, and reporting."""
    args = build_arg_parser().parse_args(argv)
    target_path = Path(args.target)

    if not target_path.exists():
        print(f"[ERROR] Target file not found: {target_path}", file=sys.stderr)
        return 2

    # 1. Load environment and build directed privilege-escalation graph
    env = load_file(target_path)
    graph = IAMAttackGraph(env)
    paths = graph.find_all_escalation_paths()
    patches = generate_remediation_plan(paths)

    # 2. Print terminal executive summary
    print("=" * 72)
    print(f"CLOUD IAM PATHFINDER SCAN REPORT | Target: {target_path}")
    print(f"Principals Analyzed: {len(env.principals)} | Escalation Paths Found: {len(paths)}")
    print("=" * 72)

    if not paths:
        print("[OK] Zero privilege-escalation paths to AdministratorAccess detected.")
    else:
        for idx, path in enumerate(paths, start=1):
            print(f"\n[{idx}] [{path.severity}] Escalation Chain from '{path.start_name}' ({path.hop_count} hops):")
            for hop_num, edge in enumerate(path.hops, start=1):
                src_short = edge.source_arn.split("/")[-1]
                dst_short = edge.target_arn.split("/")[-1]
                print(
                    f"    Hop {hop_num}: {src_short} --[{edge.technique} | {edge.mitre_id}]--> {dst_short}"
                )
                print(f"           Detail: {edge.description}")

        print("\n" + "-" * 72)
        print(f"AUTOMATED LEAST-PRIVILEGE REMEDIATION PATCHES ({len(patches)} generated)")
        print("-" * 72)
        for idx, patch in enumerate(patches, start=1):
            print(f"\nPatch #{idx} [{patch.technique}] -> Target: {patch.principal_arn}")
            print(f"Summary: {patch.summary}")
            print(json.dumps(patch.policy_document, indent=2))

    # 3. Export interactive HTML graph visualizer
    html_file = export_html_report(graph, paths, patches, args.html)
    print(f"\n[+] Interactive HTML Attack Graph exported to: {html_file.resolve()}")

    # 4. Optionally export machine-readable JSON findings
    if args.json_out:
        report_payload = {
            "target": str(target_path),
            "principals_count": len(env.principals),
            "escalation_paths": [
                {
                    "start_arn": p.start_arn,
                    "start_name": p.start_name,
                    "severity": p.severity,
                    "hop_count": p.hop_count,
                    "hops": [
                        {
                            "source_arn": h.source_arn,
                            "target_arn": h.target_arn,
                            "technique": h.technique,
                            "mitre_id": h.mitre_id,
                            "required_actions": h.required_actions,
                        }
                        for h in p.hops
                    ],
                }
                for p in paths
            ],
            "remediation_patches": [
                {
                    "principal_arn": patch.principal_arn,
                    "technique": patch.technique,
                    "summary": patch.summary,
                    "policy_document": patch.policy_document,
                }
                for patch in patches
            ],
        }
        Path(args.json_out).write_text(json.dumps(report_payload, indent=2), encoding="utf-8")
        print(f"[+] JSON report exported to: {Path(args.json_out).resolve()}")

    if args.fail_on_findings and paths:
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())