"""Baysöz Labs <baysozlabs@proton.me> — engine and loader tests."""

from __future__ import annotations

from pathlib import Path

import pytest

from baysoz_rbacpaths.analysis import analyze
from baysoz_rbacpaths.engine import effective_rules, resolved_rules, selector_matches
from baysoz_rbacpaths.loader import ManifestError, load_cluster
from baysoz_rbacpaths.model import Cluster


def manifest(tmp_path: Path, name: str, text: str) -> Path:
    path = tmp_path / name
    path.write_text(text, encoding="utf-8")
    return path


def cluster_for(tmp_path: Path, text: str) -> Cluster:
    return load_cluster([str(manifest(tmp_path, "fixture.yaml", text))])


def rule_ids(cluster: Cluster) -> set[str]:
    return {item.rule_id for item in analyze(cluster)}


def test_clean_manifest_has_no_findings(tmp_path: Path) -> None:
    cluster = cluster_for(
        tmp_path,
        """
apiVersion: rbac.authorization.k8s.io/v1
kind: Role
metadata:
  name: pod-reader
  namespace: ci
rules:
  - apiGroups: [""]
    resources: ["pods"]
    verbs: ["get"]
---
apiVersion: rbac.authorization.k8s.io/v1
kind: RoleBinding
metadata:
  name: read-pods
  namespace: ci
subjects:
  - kind: ServiceAccount
    name: bot
    namespace: ci
roleRef:
  apiGroup: rbac.authorization.k8s.io
  kind: Role
  name: pod-reader
""",
    )
    assert analyze(cluster) == []
    assert cluster.documents == 2


def test_wildcard_authority_detected(tmp_path: Path) -> None:
    cluster = cluster_for(
        tmp_path,
        """
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRole
metadata:
  name: everything
rules:
  - apiGroups: ["*"]
    resources: ["*"]
    verbs: ["*"]
---
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRoleBinding
metadata:
  name: everything-bind
subjects:
  - kind: ServiceAccount
    name: bot
    namespace: ci
roleRef:
  kind: ClusterRole
  name: everything
""",
    )
    assert "RBAC001" in rule_ids(cluster)


@pytest.mark.parametrize(
    ("verb", "resource", "group", "rule_id"),
    [
        ("escalate", "clusterroles", "rbac.authorization.k8s.io", "RBAC002"),
        ("bind", "clusterroles", "rbac.authorization.k8s.io", "RBAC003"),
        ("impersonate", "users", "", "RBAC004"),
        ("approve", "certificatesigningrequests/approval", "certificates.k8s.io", "RBAC008"),
        ("get", "nodes/proxy", "", "RBAC009"),
    ],
)
def test_escalation_primitives_detected(
    tmp_path: Path, verb: str, resource: str, group: str, rule_id: str
) -> None:
    cluster = cluster_for(
        tmp_path,
        f"""
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRole
metadata:
  name: risky
rules:
  - apiGroups: ["{group}"]
    resources: ["{resource}"]
    verbs: ["{verb}"]
---
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRoleBinding
metadata:
  name: risky-bind
subjects:
  - kind: ServiceAccount
    name: bot
    namespace: ci
roleRef:
  kind: ClusterRole
  name: risky
""",
    )
    assert rule_id in rule_ids(cluster)


def test_secret_disclosure_and_token_minting(tmp_path: Path) -> None:
    cluster = cluster_for(
        tmp_path,
        """
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRole
metadata:
  name: credential-reader
rules:
  - apiGroups: [""]
    resources: ["secrets"]
    verbs: ["list"]
  - apiGroups: [""]
    resources: ["serviceaccounts/token"]
    verbs: ["create"]
---
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRoleBinding
metadata:
  name: credential-bind
subjects:
  - kind: User
    name: contractor
roleRef:
  kind: ClusterRole
  name: credential-reader
""",
    )
    found = rule_ids(cluster)
    assert "RBAC005" in found
    assert "RBAC006" in found


def test_workload_creation_and_automount_detected(tmp_path: Path) -> None:
    cluster = cluster_for(
        tmp_path,
        """
apiVersion: rbac.authorization.k8s.io/v1
kind: Role
metadata:
  name: workload-creator
  namespace: ci
rules:
  - apiGroups: [""]
    resources: ["pods"]
    verbs: ["create"]
---
apiVersion: rbac.authorization.k8s.io/v1
kind: RoleBinding
metadata:
  name: create-pods
  namespace: ci
subjects:
  - kind: ServiceAccount
    name: bot
    namespace: ci
roleRef:
  kind: Role
  name: workload-creator
---
apiVersion: v1
kind: Pod
metadata:
  name: worker
  namespace: ci
spec:
  serviceAccountName: bot
""",
    )
    found = rule_ids(cluster)
    assert "RBAC007" in found
    assert "RBAC014" not in found


def test_nonresource_url_detected(tmp_path: Path) -> None:
    cluster = cluster_for(
        tmp_path,
        """
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRole
metadata:
  name: api-reader
rules:
  - nonResourceURLs: ["/api/*"]
    verbs: ["get"]
---
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRoleBinding
metadata:
  name: api-reader-bind
subjects:
  - kind: User
    name: auditor
roleRef:
  kind: ClusterRole
  name: api-reader
""",
    )
    assert "RBAC010" in rule_ids(cluster)


def test_builtin_cluster_admin_binding_detected(tmp_path: Path) -> None:
    cluster = cluster_for(
        tmp_path,
        """
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRoleBinding
metadata:
  name: accidental-admin
subjects:
  - kind: ServiceAccount
    name: ci-deployer
    namespace: ci
roleRef:
  kind: ClusterRole
  name: cluster-admin
""",
    )
    found = rule_ids(cluster)
    assert "RBAC011" in found
    assert "RBAC013" not in found
    assert any(
        rule.subject == "system:serviceaccount:ci:ci-deployer"
        for rule in effective_rules(cluster)
    )


def test_missing_role_reference_detected(tmp_path: Path) -> None:
    cluster = cluster_for(
        tmp_path,
        """
apiVersion: rbac.authorization.k8s.io/v1
kind: RoleBinding
metadata:
  name: dangling
  namespace: ci
subjects:
  - kind: User
    name: alice
roleRef:
  kind: Role
  name: removed-role
""",
    )
    assert "RBAC013" in rule_ids(cluster)


def test_aggregation_injection_and_closure(tmp_path: Path) -> None:
    cluster = cluster_for(
        tmp_path,
        """
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRole
metadata:
  name: contributor
  labels:
    tier: infra
rules:
  - apiGroups: [""]
    resources: ["pods"]
    verbs: ["get"]
---
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRole
metadata:
  name: aggregate
  labels:
    rbac.authorization.k8s.io/aggregate-to-admin: "true"
aggregationRule:
  clusterRoleSelectors:
    - matchLabels:
        tier: infra
---
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRole
metadata:
  name: poison
  labels:
    tier: infra
rules:
  - apiGroups: ["*"]
    resources: ["*"]
    verbs: ["*"]
""",
    )
    aggregate = cluster.role("ClusterRole", "aggregate", "")
    assert aggregate is not None
    inherited = resolved_rules(aggregate, cluster.roles)
    assert len(inherited) == 2
    assert "RBAC012" in rule_ids(cluster)


def test_selector_match_expressions() -> None:
    labels = {"tier": "infra", "owner": "platform"}
    assert selector_matches(
        labels,
        {
            "matchExpressions": [
                {"key": "tier", "operator": "In", "values": ["infra", "core"]},
                {"key": "owner", "operator": "Exists"},
                {"key": "legacy", "operator": "DoesNotExist"},
            ]
        },
    )
    assert not selector_matches(
        labels,
        {"matchExpressions": [{"key": "tier", "operator": "NotIn", "values": ["infra"]}]},
    )


def test_cyclic_aggregation_terminates(tmp_path: Path) -> None:
    cluster = cluster_for(
        tmp_path,
        """
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRole
metadata:
  name: first
  labels:
    ring: "first"
aggregationRule:
  clusterRoleSelectors:
    - matchLabels:
        ring: "second"
---
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRole
metadata:
  name: second
  labels:
    ring: "second"
aggregationRule:
  clusterRoleSelectors:
    - matchLabels:
        ring: "first"
""",
    )
    first = cluster.role("ClusterRole", "first", "")
    assert first is not None
    assert resolved_rules(first, cluster.roles) == ()


def test_implicit_group_membership_grants_secret_access(tmp_path: Path) -> None:
    cluster = cluster_for(
        tmp_path,
        """
apiVersion: v1
kind: ServiceAccount
metadata:
  name: bot
  namespace: ci
---
apiVersion: rbac.authorization.k8s.io/v1
kind: Role
metadata:
  name: group-secret-read
  namespace: ci
rules:
  - apiGroups: [""]
    resources: ["secrets"]
    verbs: ["get"]
---
apiVersion: rbac.authorization.k8s.io/v1
kind: RoleBinding
metadata:
  name: group-bind
  namespace: ci
subjects:
  - kind: Group
    name: system:serviceaccounts:ci
roleRef:
  kind: Role
  name: group-secret-read
""",
    )
    assert "RBAC005" in rule_ids(cluster)


def test_role_binding_to_cluster_role_is_namespace_scoped(tmp_path: Path) -> None:
    cluster = cluster_for(
        tmp_path,
        """
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRole
metadata:
  name: secret-reader
rules:
  - apiGroups: [""]
    resources: ["secrets"]
    verbs: ["get"]
---
apiVersion: rbac.authorization.k8s.io/v1
kind: RoleBinding
metadata:
  name: scoped
  namespace: ci
subjects:
  - kind: ServiceAccount
    name: bot
    namespace: ci
roleRef:
  kind: ClusterRole
  name: secret-reader
""",
    )
    grants = [
        rule
        for rule in effective_rules(cluster)
        if rule.subject == "system:serviceaccount:ci:bot"
    ]
    assert grants
    assert all(rule.scope == "namespace" and rule.namespace == "ci" for rule in grants)


def test_resource_names_reduce_escalation_severity(tmp_path: Path) -> None:
    cluster = cluster_for(
        tmp_path,
        """
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRole
metadata:
  name: named-esc
rules:
  - apiGroups: ["rbac.authorization.k8s.io"]
    resources: ["clusterroles"]
    verbs: ["escalate"]
    resourceNames: ["auditor"]
---
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRoleBinding
metadata:
  name: named-esc-bind
subjects:
  - kind: User
    name: alice
roleRef:
  kind: ClusterRole
  name: named-esc
""",
    )
    finding = next(item for item in analyze(cluster) if item.rule_id == "RBAC002")
    assert finding.severity == "medium"


def test_escalation_chain_through_workload_service_account(tmp_path: Path) -> None:
    cluster = cluster_for(
        tmp_path,
        """
apiVersion: rbac.authorization.k8s.io/v1
kind: Role
metadata:
  name: pod-creator
  namespace: ci
rules:
  - apiGroups: [""]
    resources: ["pods"]
    verbs: ["create"]
---
apiVersion: rbac.authorization.k8s.io/v1
kind: RoleBinding
metadata:
  name: pod-creator-bind
  namespace: ci
subjects:
  - kind: ServiceAccount
    name: builder
    namespace: ci
roleRef:
  kind: Role
  name: pod-creator
---
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRole
metadata:
  name: all-rights
rules:
  - apiGroups: ["*"]
    resources: ["*"]
    verbs: ["*"]
---
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRoleBinding
metadata:
  name: all-rights-bind
subjects:
  - kind: ServiceAccount
    name: admin-sa
    namespace: ci
roleRef:
  kind: ClusterRole
  name: all-rights
---
apiVersion: apps/v1
kind: Deployment
metadata:
  name: worker
  namespace: ci
spec:
  template:
    spec:
      serviceAccountName: admin-sa
""",
    )
    chain = next(item for item in analyze(cluster) if item.rule_id == "RBAC015")
    assert chain.subject == "system:serviceaccount:ci:builder"
    assert "sink:cluster-admin" in chain.message
    assert any("admin-sa" in value for _, value in chain.evidence)


def test_token_secret_bridge_detected(tmp_path: Path) -> None:
    cluster = cluster_for(
        tmp_path,
        """
apiVersion: v1
kind: Secret
metadata:
  name: admin-token
  namespace: ci
  annotations:
    kubernetes.io/service-account.name: admin-sa
type: kubernetes.io/service-account-token
---
apiVersion: rbac.authorization.k8s.io/v1
kind: Role
metadata:
  name: secret-reader
  namespace: ci
rules:
  - apiGroups: [""]
    resources: ["secrets"]
    verbs: ["get"]
---
apiVersion: rbac.authorization.k8s.io/v1
kind: RoleBinding
metadata:
  name: secret-reader-bind
  namespace: ci
subjects:
  - kind: ServiceAccount
    name: reader
    namespace: ci
roleRef:
  kind: Role
  name: secret-reader
---
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRole
metadata:
  name: all-rights
rules:
  - apiGroups: ["*"]
    resources: ["*"]
    verbs: ["*"]
---
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRoleBinding
metadata:
  name: all-rights-bind
subjects:
  - kind: ServiceAccount
    name: admin-sa
    namespace: ci
roleRef:
  kind: ClusterRole
  name: all-rights
""",
    )
    chain = next(item for item in analyze(cluster) if item.rule_id == "RBAC015")
    assert "reader" in chain.subject
    assert any("admin-token" in value for _, value in chain.evidence)


def test_invalid_manifests_are_rejected(tmp_path: Path) -> None:
    with pytest.raises(ManifestError, match="cannot parse manifest"):
        cluster_for(tmp_path, "kind: Role\nmetadata:\n  name: [broken\n")
    with pytest.raises(ManifestError, match="duplicate"):
        cluster_for(
            tmp_path,
            """
apiVersion: rbac.authorization.k8s.io/v1
kind: Role
metadata:
  name: duplicate
  namespace: ci
---
apiVersion: rbac.authorization.k8s.io/v1
kind: Role
metadata:
  name: duplicate
  namespace: ci
""",
        )
    with pytest.raises(ManifestError, match="requires ClusterRole"):
        cluster_for(
            tmp_path,
            """
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRoleBinding
metadata:
  name: invalid
subjects:
  - kind: User
    name: alice
roleRef:
  kind: Role
  name: local
""",
        )


def test_empty_and_non_mapping_documents_are_skipped(tmp_path: Path) -> None:
    cluster = cluster_for(
        tmp_path,
        """
---
# Baysöz Labs <baysozlabs@proton.me>
---
- not-a-mapping
---
apiVersion: v1
kind: Namespace
metadata:
  name: ci
""",
    )
    assert cluster.documents == 3
    assert "ci" in cluster.namespaces
    assert len(cluster.diagnostics) == 2
