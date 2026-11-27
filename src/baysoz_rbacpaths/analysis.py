"""Baysöz Labs <baysozlabs@proton.me> — escalation rule engine and path graph."""

from __future__ import annotations

from collections import deque
from dataclasses import dataclass

from .engine import (
    RBAC_GROUP,
    WILDCARD,
    effective_rules,
    find_capability,
    memberships,
    non_resource_match,
    resolved_rules,
    visible_rules,
)
from .model import Cluster, EffectiveRule, Location

WORKLOAD_RESOURCES = {
    "pods",
    "deployments",
    "statefulsets",
    "daemonsets",
    "replicasets",
    "replicationcontrollers",
    "jobs",
    "cronjobs",
}
SECRET_VERBS = {"get", "list", "watch"}
SINKS = {
    "sink:cluster-admin": "cluster-admin authority",
    "sink:credential-mint": "credential minting",
    "sink:node-code-exec": "node code execution",
    "sink:identity-substitution": "identity substitution",
}


@dataclass(frozen=True)
class RuleSpec:
    title: str
    severity: str
    rationale: str
    remediation: str


RULES: dict[str, RuleSpec] = {
    "RBAC001": RuleSpec(
        "Wildcard authority grant",
        "critical",
        "Wildcard verbs or resources collapse least privilege and silently absorb future APIs.",
        "Enumerate the exact verbs, resources and apiGroups required by the workload.",
    ),
    "RBAC002": RuleSpec(
        "RBAC escalate verb",
        "critical",
        "The escalate verb bypasses the API server's role-escalation prevention guard.",
        "Remove escalate from roles bound to workloads; grant the specific permissions instead.",
    ),
    "RBAC003": RuleSpec(
        "RBAC bind verb",
        "critical",
        "The bind verb allows binding roles whose permissions the subject does not already hold.",
        "Remove bind from workload identities and scope any required use with resourceNames.",
    ),
    "RBAC004": RuleSpec(
        "Unscoped impersonation",
        "critical",
        "Impersonation without resourceNames permits acting as any user, group or service account.",
        "Scope impersonation with resourceNames or replace it with constrained impersonation.",
    ),
    "RBAC005": RuleSpec(
        "Secret disclosure",
        "high",
        "get, list and watch on Secrets reveal Secret contents, including service account tokens.",
        "Scope Secret access to named Secrets and to the smallest namespace.",
    ),
    "RBAC006": RuleSpec(
        "Service account token minting",
        "high",
        "Creating serviceaccounts/token issues credentials for another identity.",
        "Restrict token creation to dedicated controllers and bound audiences.",
    ),
    "RBAC007": RuleSpec(
        "Workload creation",
        "high",
        "Creating workloads implicitly grants access to namespace Secrets and service accounts.",
        "Restrict workload creation to trusted controllers and isolate sensitive namespaces.",
    ),
    "RBAC008": RuleSpec(
        "Certificate approval authority",
        "high",
        "CSR approval or signer access mints client credentials for arbitrary identities.",
        "Limit approval to the CSR controller and constrain allowed signers.",
    ),
    "RBAC009": RuleSpec(
        "Kubelet proxy access",
        "high",
        "nodes/proxy permits direct kubelet API calls including command execution in pods.",
        "Replace nodes/proxy with nodes/metrics or nodes/stats read access.",
    ),
    "RBAC010": RuleSpec(
        "Broad non-resource URL grant",
        "medium",
        "Wildcard nonResourceURLs expose API server endpoints beyond declared resource RBAC.",
        "List only the required endpoint patterns without trailing wildcards.",
    ),
    "RBAC011": RuleSpec(
        "Built-in cluster-admin exposure",
        "critical",
        "cluster-admin ClusterRole bindings and system:masters membership are unbounded.",
        "Replace the binding with a namespace-scoped role using explicit verbs and resources.",
    ),
    "RBAC012": RuleSpec(
        "Aggregation injection surface",
        "high",
        "Aggregation labels feed permissions into built-in controller roles from many manifests.",
        "Remove escalation primitives from roles carrying "
        "rbac.authorization.k8s.io aggregate labels.",
    ),
    "RBAC013": RuleSpec(
        "Unresolvable role reference",
        "high",
        "A binding with a missing or invalid roleRef produces drift between "
        "declared and enforced access.",
        "Declare the referenced role in the scanned set or fix the roleRef kind and name.",
    ),
    "RBAC014": RuleSpec(
        "Token auto-mount blast radius",
        "medium",
        "A workload mounting a token whose identity can read Secrets widens compromise impact.",
        "Set automountServiceAccountToken to false and narrow the service account permissions.",
    ),
    "RBAC015": RuleSpec(
        "Reachable escalation chain",
        "critical",
        "A bounded path of permitted RBAC actions reaches a high-impact sink.",
        "Break the path by removing the first capability in the reported chain.",
    ),
    "RBAC016": RuleSpec(
        "Effective permission drift",
        "high",
        "A compared manifest set grants capabilities absent from the baseline.",
        "Review the added binding or rule and restore the baseline if unintended.",
    ),
}


@dataclass(frozen=True)
class Finding:
    rule_id: str
    severity: str
    subject: str
    message: str
    location: Location
    evidence: tuple[tuple[str, str], ...]

    @property
    def spec(self) -> RuleSpec:
        return RULES[self.rule_id]


def _emit(
    findings: list[Finding],
    seen: set[tuple[str, str, str, int, str]],
    rule_id: str,
    severity: str,
    subject: str,
    message: str,
    location: Location,
    evidence: tuple[tuple[str, str], ...],
) -> None:
    key = (rule_id, subject, location.path, location.line, message)
    if key in seen:
        return
    seen.add(key)
    findings.append(Finding(rule_id, severity, subject, message, location, evidence))


def _provenance_key(rule: EffectiveRule) -> tuple[str, str, str, int]:
    return (rule.source_role, rule.source_binding, rule.location.path, rule.location.line)


def _capability(
    rules: list[EffectiveRule],
    identities: set[str],
    verb: str,
    resources: set[str],
    groups: set[str],
    **kwargs: object,
) -> EffectiveRule | None:
    return find_capability(rules, identities, verb, resources, groups, **kwargs)


def _severity_for_scope(rule: EffectiveRule, cluster_severity: str, namespace_severity: str) -> str:
    return cluster_severity if rule.scope == "cluster" else namespace_severity


def _identity_rules(
    cluster: Cluster,
    rules: list[EffectiveRule],
    identity: str,
) -> list[EffectiveRule]:
    return visible_rules(rules, identity, cluster)


def _analyze_identity(
    cluster: Cluster,
    rules: list[EffectiveRule],
    identity: str,
    findings: list[Finding],
    seen: set[tuple[str, str, str, int, str]],
) -> None:
    identities = set(memberships(identity, cluster))
    visible = _identity_rules(cluster, rules, identity)
    if not visible:
        return
    sources: dict[tuple[str, str, str, int], list[str]] = {}
    for rule in visible:
        if rule.source_role == "kubernetes:system:masters":
            continue
        tokens = []
        if rule.verb == WILDCARD:
            tokens.append("verb '*'")
        if rule.resource == WILDCARD:
            tokens.append("resource '*'")
        if rule.api_group == WILDCARD:
            tokens.append("apiGroup '*'")
        if tokens:
            sources.setdefault(_provenance_key(rule), []).extend(tokens)
    for key, tokens in sorted(sources.items()):
        sample = next(rule for rule in visible if _provenance_key(rule) == key)
        broad = "verb '*'" in tokens and "resource '*'" in tokens
        severity = "critical" if sample.scope == "cluster" and broad else "high"
        if not broad:
            severity = "high" if sample.scope == "cluster" else "medium"
        _emit(
            findings,
            seen,
            "RBAC001",
            severity,
            identity,
            f"{identity} holds {', '.join(sorted(set(tokens)))} via {key[0]}",
            sample.location,
            (
                ("source_role", key[0]),
                ("source_binding", key[1]),
                ("scope", sample.scope_label),
            ),
        )

    checks = (
        ("RBAC002", "escalate", {"roles", "clusterroles"}, {RBAC_GROUP}, "critical", "medium"),
        ("RBAC003", "bind", {"roles", "clusterroles"}, {RBAC_GROUP}, "critical", "medium"),
        (
            "RBAC004",
            "impersonate",
            {"users", "groups", "serviceaccounts"},
            {""},
            "critical",
            "medium",
        ),
    )
    for rule_id, verb, resources, groups, critical, scoped in checks:
        unrestricted = _capability(
            visible, identities, verb, resources, groups, unrestricted=True
        )
        any_scope = unrestricted or _capability(visible, identities, verb, resources, groups)
        if any_scope is None:
            continue
        chosen = unrestricted or any_scope
        _emit(
            findings,
            seen,
            rule_id,
            critical if unrestricted else scoped,
            identity,
            f"{identity} can {verb} {', '.join(sorted(resources))} via {chosen.source_role}",
            chosen.location,
            (
                ("source_role", chosen.source_role),
                ("source_binding", chosen.source_binding),
                ("scope", chosen.scope_label),
                ("restricted_by_resourceNames", str(bool(chosen.resource_names))),
            ),
        )

    secret_rules = [
        rule
        for rule in visible
        if rule.resource == "secrets" and rule.verb in SECRET_VERBS
    ]
    for rule in sorted(secret_rules, key=_provenance_key):
        if rule.source_role == "kubernetes:system:masters":
            continue
        severity = "low" if rule.resource_names else _severity_for_scope(rule, "high", "medium")
        _emit(
            findings,
            seen,
            "RBAC005",
            severity,
            identity,
            f"{identity} can {rule.verb} Secrets in {rule.scope_label} via {rule.source_role}",
            rule.location,
            (
                ("source_role", rule.source_role),
                ("source_binding", rule.source_binding),
                ("scope", rule.scope_label),
                ("resourceNames", ",".join(rule.resource_names)),
            ),
        )

    token = _capability(
        visible, identities, "create", {"serviceaccounts/token"}, {""}
    )
    if token:
        _emit(
            findings,
            seen,
            "RBAC006",
            _severity_for_scope(token, "high", "medium"),
            identity,
            f"{identity} can mint service account tokens in {token.scope_label}",
            token.location,
            (
                ("source_role", token.source_role),
                ("source_binding", token.source_binding),
            ),
        )

    workload = _capability(visible, identities, "create", WORKLOAD_RESOURCES, {""})
    if workload:
        _emit(
            findings,
            seen,
            "RBAC007",
            _severity_for_scope(workload, "high", "medium"),
            identity,
            f"{identity} can create workloads in {workload.scope_label}",
            workload.location,
            (
                ("source_role", workload.source_role),
                ("source_binding", workload.source_binding),
            ),
        )

    csr = _capability(
        visible,
        identities,
        "approve",
        {"certificatesigningrequests/approval"},
        {"certificates.k8s.io"},
    )
    if csr is None:
        csr = next(
            (
                rule
                for rule in visible
                if rule.subject in identities
                and rule.resource == "signers"
                and rule.api_group == "certificates.k8s.io"
            ),
            None,
        )
    if csr:
        _emit(
            findings,
            seen,
            "RBAC008",
            "high",
            identity,
            f"{identity} has certificate approval or signer authority",
            csr.location,
            (
                ("source_role", csr.source_role),
                ("source_binding", csr.source_binding),
            ),
        )

    proxy = _capability(visible, identities, "get", {"nodes/proxy"}, {""}) or _capability(
        visible, identities, "create", {"nodes/proxy"}, {""}
    )
    if proxy:
        _emit(
            findings,
            seen,
            "RBAC009",
            "high",
            identity,
            f"{identity} can reach the kubelet proxy API",
            proxy.location,
            (
                ("source_role", proxy.source_role),
                ("source_binding", proxy.source_binding),
            ),
        )

    for rule in visible:
        broad_url = any(
            non_resource_match(url, "/api/v1") and WILDCARD in url
            for url in rule.non_resource_urls
        )
        if broad_url:
            _emit(
                findings,
                seen,
                "RBAC010",
                "medium",
                identity,
                f"{identity} can call wildcard endpoint {rule.non_resource_urls[0]}",
                rule.location,
                (
                    ("source_role", rule.source_role),
                    ("source_binding", rule.source_binding),
                ),
            )


def _analyze_bindings(
    cluster: Cluster,
    findings: list[Finding],
    seen: set[tuple[str, str, str, int, str]],
) -> None:
    bindings = sorted(
        cluster.bindings, key=lambda item: (item.location.path, item.location.line)
    )
    for binding in bindings:
        role = cluster.role(
            binding.role_ref.kind, binding.role_ref.name, binding.namespace
        )
        builtin = (
            binding.role_ref.kind == "ClusterRole"
            and binding.role_ref.name == "cluster-admin"
            and role is None
        )
        if role is None and not builtin:
            _emit(
                findings,
                seen,
                "RBAC013",
                "high",
                "binding:" + binding.name,
                f"{binding.kind}/{binding.name} references missing {binding.role_ref.kind} "
                f"{binding.role_ref.name}",
                binding.location,
                (("roleRef", f"{binding.role_ref.kind}/{binding.role_ref.name}"),),
            )
        for subject in binding.subjects:
            is_admin_subject = binding.role_ref.name == "cluster-admin" and builtin
            is_masters = subject.identity == "group:system:masters"
            if not (is_admin_subject or is_masters):
                continue
            _emit(
                findings,
                seen,
                "RBAC011",
                "critical",
                subject.identity,
                f"{subject.display()} is bound to unbounded cluster-admin authority",
                binding.location,
                (
                    ("source_binding", f"{binding.kind}/{binding.name}"),
                    ("roleRef", f"{binding.role_ref.kind}/{binding.role_ref.name}"),
                ),
            )


def _analyze_aggregation(
    cluster: Cluster,
    findings: list[Finding],
    seen: set[tuple[str, str, str, int, str]],
) -> None:
    for role in sorted(cluster.roles, key=lambda item: (item.location.path, item.location.line)):
        prefix = "rbac.authorization.k8s.io/aggregate-to-"
        aggregate_labels = [key for key, _ in role.labels if key.startswith(prefix)]
        if not aggregate_labels:
            continue
        resolved = resolved_rules(role, cluster.roles)
        dangerous = [
            rule
            for rule in resolved
            if WILDCARD in rule.verbs
            or any(
                verb in rule.verbs
                for verb in ("escalate", "bind", "impersonate", "approve")
            )
        ]
        if not dangerous:
            continue
        _emit(
            findings,
            seen,
            "RBAC012",
            "high",
            f"clusterrole:{role.name}",
            f"Aggregated ClusterRole {role.name} injects escalation authority via "
            f"{', '.join(sorted(aggregate_labels))}",
            dangerous[0].location,
            (
                ("role", role.name),
                ("aggregate_labels", ",".join(sorted(aggregate_labels))),
            ),
        )


def _analyze_automount(
    cluster: Cluster,
    rules: list[EffectiveRule],
    findings: list[Finding],
    seen: set[tuple[str, str, str, int, str]],
) -> None:
    workloads = sorted(
        cluster.workloads, key=lambda item: (item.location.path, item.location.line)
    )
    for workload in workloads:
        if not workload.automount_token:
            continue
        identities = memberships(workload.service_account, cluster)
        readable = any(
            rule.resource == "secrets" and rule.verb in SECRET_VERBS
            for rule in visible_rules(rules, workload.service_account, cluster)
        )
        mintable = _capability(
            visible_rules(rules, workload.service_account, cluster),
            identities,
            "create",
            {"serviceaccounts/token"},
            {""},
        )
        if not (readable or mintable):
            continue
        _emit(
            findings,
            seen,
            "RBAC014",
            "medium",
            workload.service_account,
            f"{workload.kind}/{workload.name} auto-mounts a token with credential access",
            workload.location,
            (
                ("service_account", workload.service_account),
                ("automountServiceAccountToken", "true"),
            ),
        )


def _build_graph(
    cluster: Cluster,
    rules: list[EffectiveRule],
    identities_all: list[str],
) -> dict[str, list[tuple[str, str]]]:
    graph: dict[str, list[tuple[str, str]]] = {}
    service_accounts = sorted(cluster.service_accounts)

    def add(node: str, target: str, evidence: str) -> None:
        graph.setdefault(node, []).append((target, evidence))

    for identity in identities_all:
        identities = set(memberships(identity, cluster))
        visible = visible_rules(rules, identity, cluster)
        impersonate = _capability(
            visible,
            identities,
            "impersonate",
            {"users", "groups", "serviceaccounts"},
            {""},
            unrestricted=True,
        )
        if impersonate:
            add(identity, "sink:identity-substitution", "unscoped impersonate verb")
            for account in service_accounts:
                add(identity, account, f"impersonate {account}")
            add(identity, "user:system:admin", "impersonate admin identity")

        for namespace in sorted(cluster.namespaces):
            workload = _capability(
                visible,
                identities,
                "create",
                WORKLOAD_RESOURCES,
                {""},
                namespace=namespace,
                unrestricted=True,
            )
            if workload is None:
                continue
            for account in service_accounts:
                if account.startswith(f"system:serviceaccount:{namespace}:"):
                    add(
                        identity,
                        account,
                        f"create workloads in {namespace} and select {account}",
                    )

        for secret in sorted(cluster.token_secrets, key=lambda item: (item.namespace, item.name)):
            readable = _capability(
                visible,
                identities,
                "get",
                {"secrets"},
                {""},
                namespace=secret.namespace,
            )
            if readable:
                account = f"system:serviceaccount:{secret.namespace}:{secret.service_account}"
                add(
                    identity,
                    account,
                    f"read token Secret {secret.namespace}/{secret.name}",
                )

        secret_all = _capability(
            visible, identities, "list", {"secrets"}, {""}, cluster_only=True
        )
        if secret_all:
            add(identity, "sink:credential-mint", "cluster-wide Secret listing")

        if _capability(visible, identities, "create", {"serviceaccounts/token"}, {""}):
            add(identity, "sink:credential-mint", "create serviceaccounts/token")

        if _capability(
            visible,
            identities,
            "approve",
            {"certificatesigningrequests/approval"},
            {"certificates.k8s.io"},
        ):
            add(identity, "sink:credential-mint", "approve certificate signing requests")

        if _capability(visible, identities, "get", {"nodes/proxy"}, {""}):
            add(identity, "sink:node-code-exec", "get nodes/proxy")

        bind = _capability(
            visible, identities, "bind", {"roles", "clusterroles"}, {RBAC_GROUP}, unrestricted=True
        )
        create_binding = _capability(
            visible, identities, "create", {"clusterrolebindings"}, {RBAC_GROUP}
        )
        if bind and create_binding:
            add(
                identity,
                "sink:cluster-admin",
                "bind cluster-admin and create a ClusterRoleBinding",
            )

        escalate = _capability(
            visible,
            identities,
            "escalate",
            {"roles", "clusterroles"},
            {RBAC_GROUP},
            unrestricted=True,
        )
        create_role = _capability(
            visible, identities, "create", {"clusterroles"}, {RBAC_GROUP}
        )
        if escalate and create_role:
            add(
                identity,
                "sink:cluster-admin",
                "escalate a ClusterRole and create it",
            )

        admin = _capability(
            visible, identities, WILDCARD, {WILDCARD}, {WILDCARD}, cluster_only=True
        )
        if admin:
            add(identity, "sink:cluster-admin", "cluster-wide wildcard authority")

    for node, edges in graph.items():
        graph[node] = sorted(set(edges))
    return graph


def _find_chain(
    start: str, graph: dict[str, list[tuple[str, str]]], max_depth: int
) -> tuple[list[str], list[str]] | None:
    queue: deque[tuple[str, list[str], list[str]]] = deque([(start, [start], [])])
    visited = {start}
    while queue:
        node, path, evidence = queue.popleft()
        if len(path) - 1 >= max_depth:
            continue
        for target, reason in graph.get(node, []):
            if target in visited:
                continue
            visited.add(target)
            next_path = path + [target]
            next_evidence = evidence + [reason]
            if target.startswith("sink:"):
                if len(next_path) - 1 >= 2:
                    return next_path, next_evidence
                continue
            queue.append((target, next_path, next_evidence))
    return None


def _analyze_chains(
    cluster: Cluster,
    rules: list[EffectiveRule],
    identities_all: list[str],
    max_depth: int,
    findings: list[Finding],
    seen: set[tuple[str, str, str, int, str]],
) -> None:
    graph = _build_graph(cluster, rules, identities_all)
    for identity in identities_all:
        chain = _find_chain(identity, graph, max_depth)
        if chain is None:
            continue
        path, evidence = chain
        sink = path[-1]
        _emit(
            findings,
            seen,
            "RBAC015",
            "critical",
            identity,
            f"Escalation path {identity} => {SINKS.get(sink, sink)}: "
            + " -> ".join(path),
            Location("graph", 0, 0),
            tuple((f"hop_{index}", item) for index, item in enumerate(evidence, start=1)),
        )


def analyze(cluster: Cluster, max_depth: int = 4) -> list[Finding]:
    rules = list(effective_rules(cluster))
    findings: list[Finding] = []
    seen: set[tuple[str, str, str, int, str]] = set()
    identities_all = cluster.principals()
    for identity in identities_all:
        _analyze_identity(cluster, rules, identity, findings, seen)
    _analyze_bindings(cluster, findings, seen)
    _analyze_aggregation(cluster, findings, seen)
    _analyze_automount(cluster, rules, findings, seen)
    _analyze_chains(cluster, rules, identities_all, max_depth, findings, seen)
    return sorted(
        findings,
        key=lambda item: (
            -{"low": 0, "medium": 1, "high": 2, "critical": 3}[item.severity],
            item.rule_id,
            item.subject,
            item.location.path,
            item.location.line,
            item.message,
        ),
    )
