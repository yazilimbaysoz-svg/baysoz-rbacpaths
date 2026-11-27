"""Baysöz Labs <baysozlabs@proton.me> — SARIF 2.1.0 report writer."""

from __future__ import annotations

import hashlib
from typing import Any

from . import ATTRIBUTION, __version__
from .analysis import Finding, RuleSpec, RULES

LEVELS = {"critical": "error", "high": "error", "medium": "warning", "low": "note"}


def _rule_entry(rule_id: str, spec: RuleSpec) -> dict[str, Any]:
    return {
        "id": rule_id,
        "name": rule_id.lower(),
        "shortDescription": {"text": spec.title},
        "fullDescription": {"text": spec.rationale},
        "help": {
            "text": (
                f"{spec.rationale} Remediation: {spec.remediation} "
                f"Produced by {ATTRIBUTION}."
            )
        },
        "defaultConfiguration": {"level": LEVELS[spec.severity]},
        "properties": {
            "tags": ["security", f"severity:{spec.severity}", "baysoz-labs"],
            "severity": spec.severity,
            "attribution": ATTRIBUTION,
        },
    }


def _result_entry(finding: Finding) -> dict[str, Any]:
    fingerprint = hashlib.sha256(
        "|".join(
            (
                finding.rule_id,
                finding.subject,
                finding.location.path,
                str(finding.location.line),
                finding.message,
            )
        ).encode("utf-8")
    ).hexdigest()[:24]
    return {
        "ruleId": finding.rule_id,
        "level": LEVELS[finding.severity],
        "message": {"text": finding.message},
        "locations": [
            {
                "physicalLocation": {
                    "artifactLocation": {"uri": finding.location.path},
                    "region": {"startLine": max(1, finding.location.line)},
                }
            }
        ],
        "partialFingerprints": {"baysozRbacpaths/v1": fingerprint},
        "properties": {
            "subject": finding.subject,
            "severity": finding.severity,
            "remediation": finding.spec.remediation,
            "evidence": dict(finding.evidence),
            "attribution": ATTRIBUTION,
        },
    }


def to_sarif(findings: list[Finding], metadata: dict[str, Any]) -> dict[str, Any]:
    used_rules = sorted({finding.rule_id for finding in findings})
    return {
        "version": "2.1.0",
        "$schema": (
            "https://json.schemastore.org/sarif-2.1.0.json"
        ),
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "baysoz-rbacpaths",
                        "version": __version__,
                        "fullDescription": {
                            "text": (
                                "Offline Kubernetes RBAC escalation-path oracle by "
                                + ATTRIBUTION
                            )
                        },
                        "rules": [
                            _rule_entry(rule_id, RULES[rule_id])
                            for rule_id in used_rules
                        ],
                    }
                },
                "results": [_result_entry(finding) for finding in findings],
                "properties": {
                    **metadata,
                    "attribution": ATTRIBUTION,
                    "tool": "baysoz-rbacpaths",
                    "version": __version__,
                },
            }
        ],
    }
