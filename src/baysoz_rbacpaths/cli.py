"""Baysöz Labs <baysozlabs@proton.me> — command-line interface."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any, Sequence

from . import ATTRIBUTION, __version__
from .analysis import RULES, analyze
from .diff import compare
from .engine import effective_rules, memberships
from .loader import ManifestError, load_cluster
from .model import Cluster
from .report import (
    fails_threshold,
    render_explain,
    render_explain_json,
    render_json,
    render_rules,
    render_text,
)
from .sarif import to_sarif

VERSION_TEXT = f"rbacpaths {__version__} — {ATTRIBUTION}"
FORMATS = ("text", "json", "sarif")
THRESHOLDS = ("none", "low", "medium", "high", "critical")


def _with_attribution(description: str) -> str:
    return f"{description}\n\n{ATTRIBUTION}"


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="rbacpaths",
        description=_with_attribution(
            "Offline Kubernetes RBAC escalation-path oracle with SARIF CI gates."
        ),
        epilog=ATTRIBUTION,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument("--version", action="version", version=VERSION_TEXT)
    commands = parser.add_subparsers(dest="command", required=True)

    scan = commands.add_parser(
        "scan",
        description=_with_attribution("Analyze manifests for RBAC escalation paths."),
        epilog=ATTRIBUTION,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    scan.add_argument("paths", nargs="+", help="manifest files or directories")
    scan.add_argument("--format", choices=FORMATS, default="text")
    scan.add_argument("--output", help="write report to file instead of stdout")
    scan.add_argument("--fail-on", choices=THRESHOLDS, default="high")
    scan.add_argument("--max-depth", type=int, default=4)
    scan.add_argument("--version", action="version", version=VERSION_TEXT)

    explain = commands.add_parser(
        "explain",
        description=_with_attribution("Resolve effective permissions for one principal."),
        epilog=ATTRIBUTION,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    explain.add_argument("paths", nargs="+", help="manifest files or directories")
    explain.add_argument("--subject", required=True, help="principal identity")
    explain.add_argument("--format", choices=("text", "json"), default="text")
    explain.add_argument("--version", action="version", version=VERSION_TEXT)

    drift = commands.add_parser(
        "diff",
        description=_with_attribution("Compare effective permissions between two manifest sets."),
        epilog=ATTRIBUTION,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    drift.add_argument("baseline", help="baseline manifest file or directory")
    drift.add_argument("current", help="current manifest file or directory")
    drift.add_argument("--format", choices=FORMATS, default="text")
    drift.add_argument("--output", help="write report to file instead of stdout")
    drift.add_argument("--fail-on", choices=THRESHOLDS, default="high")
    drift.add_argument("--version", action="version", version=VERSION_TEXT)

    rules = commands.add_parser(
        "rules",
        description=_with_attribution("List built-in escalation rules."),
        epilog=ATTRIBUTION,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    rules.add_argument("--format", choices=("text", "json"), default="text")
    rules.add_argument("--version", action="version", version=VERSION_TEXT)
    return parser


def _stats(cluster: Cluster) -> dict[str, int]:
    return {
        "files": cluster.files,
        "documents": cluster.documents,
        "principals": len(cluster.principals()),
        "roles": len(cluster.roles),
        "bindings": len(cluster.bindings),
    }


def _emit_output(text: str, output: str | None) -> None:
    if output:
        Path(output).write_text(text, encoding="utf-8")
    else:
        sys.stdout.write(text)


def _emit_sarif(
    findings: list[Any], metadata: dict[str, Any], output: str | None
) -> None:
    payload = json.dumps(
        to_sarif(findings, metadata), indent=2, ensure_ascii=False, sort_keys=True
    )
    _emit_output(payload + "\n", output)


def _normalize_subject(raw: str, cluster: Cluster) -> str:
    if raw.startswith("system:serviceaccount:") or raw.startswith(("user:", "group:")):
        return raw
    if raw.startswith("sa:"):
        parts = raw[3:].split("/", 1)
        if len(parts) == 2:
            return f"system:serviceaccount:{parts[0]}:{parts[1]}"
    known = set(cluster.service_accounts)
    for binding in cluster.bindings:
        known.update(subject.identity for subject in binding.subjects)
    matches = [identity for identity in known if identity.endswith(f":{raw}")]
    if len(matches) == 1:
        return matches[0]
    if "/" in raw:
        return "system:serviceaccount:" + raw.replace("/", ":", 1)
    return f"user:{raw}"


def _run_scan(args: argparse.Namespace) -> int:
    cluster = load_cluster(args.paths)
    findings = analyze(cluster, args.max_depth)
    stats = _stats(cluster)
    if args.format == "sarif":
        _emit_sarif(findings, {"stats": stats, "operation": "scan"}, args.output)
    elif args.format == "json":
        _emit_output(render_json(findings, stats, args.fail_on), args.output)
    else:
        _emit_output(render_text(findings, stats, args.fail_on), args.output)
    return 1 if fails_threshold(findings, args.fail_on) else 0


def _run_explain(args: argparse.Namespace) -> int:
    cluster = load_cluster(args.paths)
    identity = _normalize_subject(args.subject, cluster)
    rules = [
        rule
        for rule in effective_rules(cluster)
        if rule.subject in memberships(identity, cluster)
    ]
    if args.format == "json":
        sys.stdout.write(render_explain_json(identity, rules))
    else:
        sys.stdout.write(render_explain(identity, rules, cluster))
    return 0


def _run_diff(args: argparse.Namespace) -> int:
    baseline = load_cluster([args.baseline])
    current = load_cluster([args.current])
    findings = compare(baseline, current)
    stats = _stats(current)
    if args.format == "sarif":
        metadata = {
            "stats": stats,
            "operation": "diff",
            "baseline": args.baseline,
            "current": args.current,
        }
        _emit_sarif(findings, metadata, args.output)
    elif args.format == "json":
        _emit_output(render_json(findings, stats, args.fail_on), args.output)
    else:
        _emit_output(render_text(findings, stats, args.fail_on), args.output)
    return 1 if fails_threshold(findings, args.fail_on) else 0


def _run_rules(args: argparse.Namespace) -> int:
    if args.format == "json":
        payload = {
            "tool": "baysoz-rbacpaths",
            "version": __version__,
            "attribution": ATTRIBUTION,
            "rules": [
                {
                    "id": rule_id,
                    "severity": RULES[rule_id].severity,
                    "title": RULES[rule_id].title,
                    "rationale": RULES[rule_id].rationale,
                    "remediation": RULES[rule_id].remediation,
                }
                for rule_id in sorted(RULES)
            ],
        }
        sys.stdout.write(
            json.dumps(payload, indent=2, ensure_ascii=False, sort_keys=True) + "\n"
        )
    else:
        sys.stdout.write(render_rules())
    return 0


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        if args.command == "scan":
            return _run_scan(args)
        if args.command == "explain":
            return _run_explain(args)
        if args.command == "diff":
            return _run_diff(args)
        return _run_rules(args)
    except ManifestError as error:
        sys.stderr.write(f"error: {error}\n{ATTRIBUTION}\n")
        return 2
