"""StratumIAM CLI & CI/CD Pre-Merge Minimum Security Baseline Gatekeeper."""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

BACKEND_DIR = Path(__file__).resolve().parent.parent / "backend"
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

from app.data.scenarios import get_demo_scenarios  # noqa: E402
from app.engine.baseline import evaluate_baseline  # noqa: E402
from app.engine.graph import build_attack_graph  # noqa: E402
from app.engine.importer import parse_raw_payload_to_snapshot  # noqa: E402


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="stratum-iam",
        description="StratumIAM Multi-Cloud Minimum Security Baseline & IAM Gatekeeper CLI",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    scan_cmd = sub.add_parser("scan", help="Scan a Terraform/IAM JSON file or built-in scenario")
    scan_cmd.add_argument("--file", type=Path, help="Path to Terraform plan or AWS IAM policy JSON")
    scan_cmd.add_argument("--scenario", type=str, default="healthcare_migration", help="Demo scenario ID")
    scan_cmd.add_argument("--fail-on-critical", action="store_true", help="Exit 2 if CRITICAL findings exist")
    scan_cmd.add_argument("--json", action="store_true", dest="as_json", help="Output machine-readable JSON")

    args = parser.parse_args(argv)
    if args.command == "scan":
        if args.file:
            raw = args.file.read_text(encoding="utf-8")
            snapshot = parse_raw_payload_to_snapshot(raw, name=args.file.name)
        else:
            scenarios = get_demo_scenarios()
            if args.scenario not in scenarios:
                print(f"Unknown scenario '{args.scenario}'. Available: {', '.join(scenarios)}", file=sys.stderr)
                return 1
            snapshot = scenarios[args.scenario]

        assessment = evaluate_baseline(snapshot)
        graph = build_attack_graph(snapshot)

        if args.as_json:
            print(
                json.dumps(
                    {
                        "assessment": assessment.model_dump(),
                        "blast_radius_percentage": graph.blast_radius_percentage,
                        "attack_paths": [p.model_dump() for p in graph.attack_paths],
                    },
                    indent=2,
                )
            )
        else:
            print(f"\n=== StratumIAM Baseline Gatekeeper: {snapshot.name} ===")
            print(
                f"Readiness Score : {assessment.readiness_score}% [{assessment.certification_status}]"
            )
            print(
                f"Controls        : {assessment.passed_controls}/{assessment.total_controls_evaluated} passed "
                f"(~{assessment.estimated_manual_review_hours_saved}h manual review saved)"
            )
            print(f"Blast Radius    : {graph.blast_radius_percentage}% crown-jewel reachability")
            print(
                f"Severities      : CRITICAL={assessment.severity_counts['CRITICAL']} "
                f"HIGH={assessment.severity_counts['HIGH']} MEDIUM={assessment.severity_counts['MEDIUM']}"
            )
            for f in assessment.findings:
                print(f"  - [{f.severity.value}] {f.control_id} | {f.resource_name}: {f.title}")
            if graph.attack_paths:
                print("\nTop Attack Paths:")
                for p in graph.attack_paths[:3]:
                    print(f"  * {p.path_id} (Risk {p.risk_score}/100): {p.summary}")

        if args.fail_on_critical and assessment.severity_counts["CRITICAL"] > 0:
            return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
