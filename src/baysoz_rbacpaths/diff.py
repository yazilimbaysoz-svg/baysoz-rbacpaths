"""Baysöz Labs <baysozlabs@proton.me> — effective-permission drift comparison."""

from __future__ import annotations

from .analysis import Finding, analyze
from .engine import effective_rules
from .model import Cluster


def compare(baseline: Cluster, current: Cluster) -> list[Finding]:
    base_rules = {rule.signature() for rule in effective_rules(baseline)}
    current_rules = list(effective_rules(current))
    base_chains = {
        item.message for item in analyze(baseline) if item.rule_id == "RBAC015"
    }
    findings: list[Finding] = []
    seen: set[tuple[str, str, str, int, str]] = set()
    for rule in current_rules:
        signature = rule.signature()
        if signature in base_rules:
            continue
        key = ("RBAC016", rule.subject, rule.location.path, rule.location.line, signature)
        if key in seen:
            continue
        seen.add(key)
        severity = "high" if rule.scope == "cluster" else "medium"
        findings.append(
            Finding(
                rule_id="RBAC016",
                severity=severity,
                subject=rule.subject,
                message=(
                    f"New effective grant in {rule.scope_label}: "
                    f"{rule.verb} {rule.api_group}/{rule.resource or 'nonResourceURL'} "
                    f"via {rule.source_role}"
                ),
                location=rule.location,
                evidence=(
                    ("source_role", rule.source_role),
                    ("source_binding", rule.source_binding),
                    ("scope", rule.scope_label),
                ),
            )
        )
    for item in analyze(current):
        if item.rule_id != "RBAC015" or item.message in base_chains:
            continue
        key = (
            item.rule_id,
            item.subject,
            item.location.path,
            item.location.line,
            item.message,
        )
        if key in seen:
            continue
        seen.add(key)
        findings.append(item)
    return findings
