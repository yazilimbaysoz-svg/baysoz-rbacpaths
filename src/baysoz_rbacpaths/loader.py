"""Baysöz Labs <baysozlabs@proton.me> — deterministic Kubernetes manifest loader."""

from __future__ import annotations

from pathlib import Path
from typing import Any

import yaml

from .model import (
    Binding,
    Cluster,
    Location,
    PolicyRule,
    Role,
    RoleRef,
    Subject,
    TokenSecret,
    Workload,
)

RBAC_API_VERSION = "rbac.authorization.k8s.io/v1"
RBAC_KINDS = {"Role", "ClusterRole", "RoleBinding", "ClusterRoleBinding"}
POD_TEMPLATE_KINDS = {
    "Deployment",
    "StatefulSet",
    "DaemonSet",
    "ReplicaSet",
    "ReplicationController",
    "Job",
    "CronJob",
}
WORKLOAD_KINDS = POD_TEMPLATE_KINDS | {"Pod"}
VALID_OPERATORS = {"In", "NotIn", "Exists", "DoesNotExist"}


class ManifestError(ValueError):
    """Baysöz Labs <baysozlabs@proton.me> — deterministic manifest validation error."""


def _string_list(value: Any, field_name: str, context: str) -> tuple[str, ...]:
    if value is None:
        return ()
    if not isinstance(value, list) or not all(isinstance(item, str) for item in value):
        raise ManifestError(f"{context}: {field_name} must be a list of strings")
    return tuple(value)


def _mapping(value: Any, field_name: str, context: str) -> dict[str, Any]:
    if not isinstance(value, dict):
        raise ManifestError(f"{context}: {field_name} must be a mapping")
    return value


def _rule_lines(node: Any) -> list[int]:
    if not isinstance(node, yaml.MappingNode):
        return []
    for key, value in node.value:
        if isinstance(key, yaml.ScalarNode) and key.value == "rules":
            if isinstance(value, yaml.SequenceNode):
                return [item.start_mark.line + 1 for item in value.value]
    return []


def _selector(selector: Any, context: str) -> dict[str, Any]:
    result = _mapping(selector, "aggregation selector", context)
    match_labels = _mapping(result.get("matchLabels", {}), "matchLabels", context)
    if not all(isinstance(k, str) and isinstance(v, str) for k, v in match_labels.items()):
        raise ManifestError(f"{context}: matchLabels must map strings to strings")
    expressions = result.get("matchExpressions", [])
    if not isinstance(expressions, list):
        raise ManifestError(f"{context}: matchExpressions must be a list")
    for expression in expressions:
        item = _mapping(expression, "matchExpression", context)
        if item.get("operator") not in VALID_OPERATORS:
            raise ManifestError(f"{context}: unsupported label selector operator")
        if not isinstance(item.get("key"), str):
            raise ManifestError(f"{context}: matchExpression key must be a string")
        if item.get("operator") in {"In", "NotIn"} and not _string_list(
            item.get("values"), "values", context
        ):
            raise ManifestError(f"{context}: matchExpression values must be a list")
    return dict(result)


def _parse_role(
    data: dict[str, Any], location: Location, lines: list[int], cluster: Cluster
) -> None:
    name = data["metadata"]["name"]
    namespace = "" if location_line_kind(data) == "ClusterRole" else str(
        data["metadata"].get("namespace", "default")
    )
    kind = location_line_kind(data)
    rules_data = data.get("rules", [])
    if not isinstance(rules_data, list):
        raise ManifestError(f"{location.display()}: rules must be a list")
    rules: list[PolicyRule] = []
    for index, item in enumerate(rules_data):
        entry = _mapping(item, f"rules[{index}]", location.display())
        rule_line = lines[index] if index < len(lines) else location.line
        rule_location = Location(location.path, rule_line, location.document)
        rules.append(
            PolicyRule(
                api_groups=_string_list(entry.get("apiGroups"), "apiGroups", location.display()),
                resources=_string_list(entry.get("resources"), "resources", location.display()),
                verbs=_string_list(entry.get("verbs"), "verbs", location.display()),
                resource_names=_string_list(
                    entry.get("resourceNames"), "resourceNames", location.display()
                ),
                non_resource_urls=_string_list(
                    entry.get("nonResourceURLs"), "nonResourceURLs", location.display()
                ),
                location=rule_location,
                index=index,
            )
        )
    aggregation: list[dict[str, Any]] = []
    if kind == "ClusterRole" and "aggregationRule" in data:
        aggregation_rule = _mapping(data["aggregationRule"], "aggregationRule", location.display())
        selectors = aggregation_rule.get("clusterRoleSelectors", [])
        if not isinstance(selectors, list):
            raise ManifestError(f"{location.display()}: clusterRoleSelectors must be a list")
        aggregation = [_selector(item, location.display()) for item in selectors]
    labels_data = _mapping(data["metadata"].get("labels", {}), "labels", location.display())
    if not all(isinstance(k, str) and isinstance(v, str) for k, v in labels_data.items()):
        raise ManifestError(f"{location.display()}: labels must map strings to strings")
    role = Role(
        kind=kind,
        name=name,
        namespace=namespace,
        labels=tuple(sorted(labels_data.items())),
        rules=tuple(rules),
        aggregation_selectors=tuple(aggregation),
        location=location,
    )
    if cluster.role(kind, name, namespace) is not None:
        raise ManifestError(f"{location.display()}: duplicate {kind} {namespace}/{name}")
    cluster.roles.append(role)
    if namespace:
        cluster.namespaces.add(namespace)


def location_line_kind(data: dict[str, Any]) -> str:
    return str(data["kind"])


def _parse_binding(data: dict[str, Any], location: Location, cluster: Cluster) -> None:
    kind = location_line_kind(data)
    name = data["metadata"]["name"]
    namespace = "" if kind == "ClusterRoleBinding" else str(
        data["metadata"].get("namespace", "default")
    )
    role_ref_data = _mapping(data.get("roleRef"), "roleRef", location.display())
    role_kind = role_ref_data.get("kind")
    role_name = role_ref_data.get("name")
    if not isinstance(role_name, str):
        raise ManifestError(f"{location.display()}: roleRef.name must be a string")
    if kind == "ClusterRoleBinding" and role_kind != "ClusterRole":
        raise ManifestError(
            f"{location.display()}: ClusterRoleBinding requires ClusterRole roleRef"
        )
    if kind == "RoleBinding" and role_kind not in {"Role", "ClusterRole"}:
        raise ManifestError(f"{location.display()}: RoleBinding roleRef kind is invalid")
    subjects_data = data.get("subjects", [])
    if not isinstance(subjects_data, list):
        raise ManifestError(f"{location.display()}: subjects must be a list")
    subjects: list[Subject] = []
    for item in subjects_data:
        subject_data = _mapping(item, "subject", location.display())
        subject_kind = subject_data.get("kind")
        subject_name = subject_data.get("name")
        if subject_kind not in {"User", "Group", "ServiceAccount"}:
            raise ManifestError(f"{location.display()}: unsupported subject kind")
        if not isinstance(subject_name, str) or not subject_name:
            raise ManifestError(f"{location.display()}: subject name must be a string")
        subject_namespace = str(subject_data.get("namespace", namespace or "default"))
        subjects.append(
            Subject(
                kind=subject_kind,
                name=subject_name,
                namespace=subject_namespace if subject_kind == "ServiceAccount" else "",
            )
        )
    binding = Binding(
        kind=kind,
        name=name,
        namespace=namespace,
        role_ref=RoleRef(kind=str(role_kind), name=role_name),
        subjects=tuple(subjects),
        location=location,
    )
    if any(
        existing.kind == kind and existing.name == name and existing.namespace == namespace
        for existing in cluster.bindings
    ):
        raise ManifestError(f"{location.display()}: duplicate {kind} {namespace}/{name}")
    cluster.bindings.append(binding)
    if namespace:
        cluster.namespaces.add(namespace)
    for subject in subjects:
        if subject.kind == "ServiceAccount":
            cluster.namespaces.add(subject.namespace)


def _parse_service_account(data: dict[str, Any], location: Location, cluster: Cluster) -> None:
    name = data["metadata"]["name"]
    namespace = str(data["metadata"].get("namespace", "default"))
    identity = f"system:serviceaccount:{namespace}:{name}"
    cluster.service_accounts[identity] = f"{namespace}/{name}"
    cluster.namespaces.add(namespace)


def _parse_workload(data: dict[str, Any], location: Location, cluster: Cluster) -> None:
    kind = location_line_kind(data)
    name = data["metadata"]["name"]
    namespace = str(data["metadata"].get("namespace", "default"))
    spec = _mapping(data.get("spec", {}), "spec", location.display())
    if kind == "CronJob":
        spec = _mapping(
            _mapping(spec.get("jobTemplate", {}), "jobTemplate", location.display()).get(
                "spec", {}
            ),
            "jobTemplate.spec",
            location.display(),
        )
        pod_spec = _mapping(
            _mapping(spec.get("template", {}), "template", location.display()).get("spec", {}),
            "template.spec",
            location.display(),
        )
    elif kind == "Pod":
        pod_spec = spec
    else:
        pod_spec = _mapping(
            _mapping(spec.get("template", {}), "template", location.display()).get("spec", {}),
            "template.spec",
            location.display(),
        )
    service_account = str(pod_spec.get("serviceAccountName", "default"))
    automount = pod_spec.get("automountServiceAccountToken", True)
    if not isinstance(automount, bool):
        raise ManifestError(f"{location.display()}: automountServiceAccountToken must be boolean")
    identity = f"system:serviceaccount:{namespace}:{service_account}"
    cluster.workloads.append(
        Workload(kind, name, namespace, identity, automount, location)
    )
    cluster.service_accounts.setdefault(identity, f"{namespace}/{service_account}")
    cluster.namespaces.add(namespace)


def _parse_secret(data: dict[str, Any], location: Location, cluster: Cluster) -> None:
    if data.get("type") != "kubernetes.io/service-account-token":
        return
    metadata = _mapping(data["metadata"], "metadata", location.display())
    annotations = _mapping(metadata.get("annotations", {}), "annotations", location.display())
    account = annotations.get("kubernetes.io/service-account.name")
    if not isinstance(account, str) or not account:
        return
    namespace = str(metadata.get("namespace", "default"))
    cluster.token_secrets.append(
        TokenSecret(str(metadata["name"]), namespace, account, location)
    )
    cluster.namespaces.add(namespace)


def _parse_document(
    data: dict[str, Any], location: Location, lines: list[int], cluster: Cluster
) -> None:
    kind = data.get("kind")
    if not isinstance(kind, str):
        cluster.diagnostics.append(f"{location.display()}: document without kind skipped")
        return
    if kind in RBAC_KINDS:
        if data.get("apiVersion") != RBAC_API_VERSION:
            raise ManifestError(f"{location.display()}: {kind} requires {RBAC_API_VERSION}")
        metadata = _mapping(data.get("metadata"), "metadata", location.display())
        if not isinstance(metadata.get("name"), str) or not metadata["name"]:
            raise ManifestError(f"{location.display()}: {kind} metadata.name is required")
    if kind in {"Role", "ClusterRole"}:
        _parse_role(data, location, lines, cluster)
    elif kind in {"RoleBinding", "ClusterRoleBinding"}:
        _parse_binding(data, location, cluster)
    elif kind == "ServiceAccount":
        _parse_service_account(data, location, cluster)
    elif kind in WORKLOAD_KINDS:
        _parse_workload(data, location, cluster)
    elif kind == "Secret":
        _parse_secret(data, location, cluster)
    elif kind == "Namespace":
        name = _mapping(data.get("metadata", {}), "metadata", location.display()).get("name")
        if isinstance(name, str):
            cluster.namespaces.add(name)


def _collect_files(paths: list[str]) -> list[Path]:
    files: list[Path] = []
    for raw in paths:
        path = Path(raw)
        if path.is_dir():
            files.extend(
                item
                for item in path.rglob("*")
                if item.is_file() and item.suffix.lower() in {".yaml", ".yml", ".json"}
            )
        elif path.is_file():
            files.append(path)
        else:
            raise ManifestError(f"{raw}: path does not exist")
    unique = sorted({item.resolve() for item in files}, key=lambda item: str(item))
    return unique


def load_cluster(paths: list[str]) -> Cluster:
    cluster = Cluster()
    collected = _collect_files(paths)
    cluster.files = len(collected)
    for path in collected:
        try:
            text = path.read_text(encoding="utf-8")
            nodes = list(yaml.compose_all(text, Loader=yaml.SafeLoader))
        except (OSError, UnicodeError, yaml.YAMLError) as error:
            raise ManifestError(f"{path}: cannot parse manifest: {error}") from error
        constructor = yaml.constructor.SafeConstructor()
        for index, node in enumerate(nodes):
            cluster.documents += 1
            location = Location(path.name, node.start_mark.line + 1, index)
            lines = _rule_lines(node)
            try:
                data = constructor.construct_document(node)
            except yaml.YAMLError as error:
                raise ManifestError(f"{location.display()}: cannot construct document") from error
            if data is None:
                cluster.diagnostics.append(f"{location.display()}: empty document skipped")
                continue
            if not isinstance(data, dict):
                cluster.diagnostics.append(f"{location.display()}: non-mapping document skipped")
                continue
            _parse_document(data, location, lines, cluster)
    if not cluster.namespaces:
        cluster.namespaces.add("default")
    return cluster
