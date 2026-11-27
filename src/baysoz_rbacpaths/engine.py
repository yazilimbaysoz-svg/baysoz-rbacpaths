"""Baysöz Labs <baysozlabs@proton.me> — RBAC resolution and effective permissions."""

from __future__ import annotations

from .model import Cluster, EffectiveRule, Location, PolicyRule, Role

WILDCARD = "*"
RBAC_GROUP = "rbac.authorization.k8s.io"


def role_key(role: Role) -> tuple[str, str, str]:
    return (role.kind, role.name, role.namespace)


def selector_matches(labels: dict[str, str], selector: dict[str, object]) -> bool:
    match_labels = selector.get("matchLabels", {})
    if not isinstance(match_labels, dict):
        return False
    for key, value in match_labels.items():
        if labels.get(str(key)) != str(value):
            return False
    expressions = selector.get("matchExpressions", [])
    if not isinstance(expressions, list):
        return False
    for raw in expressions:
        if not isinstance(raw, dict):
            return False
        key = str(raw.get("key", ""))
        operator = raw.get("operator")
        values = tuple(str(item) for item in raw.get("values", []) or [])
        if operator == "In" and labels.get(key) not in values:
            return False
        if operator == "NotIn" and labels.get(key) in values:
            return False
        if operator == "Exists" and key not in labels:
            return False
        if operator == "DoesNotExist" and key in labels:
            return False
    return True


def resolved_rules(
    role: Role, roles: list[Role], seen: frozenset[tuple[str, str, str]] = frozenset()
) -> tuple[PolicyRule, ...]:
    key = role_key(role)
    if key in seen:
        return ()
    next_seen = seen | {key}
    rules = list(role.rules)
    if role.kind == "ClusterRole" and role.aggregation_selectors:
        for candidate in sorted(roles, key=lambda item: (item.name, item.location.path)):
            candidate_key = role_key(candidate)
            if candidate.kind != "ClusterRole" or candidate_key in next_seen:
                continue
            if any(
                selector_matches(candidate.label_map, selector)
                for selector in role.aggregation_selectors
            ):
                rules.extend(resolved_rules(candidate, roles, next_seen))
    return tuple(
        sorted(rules, key=lambda item: (item.location.path, item.location.line, item.index))
    )


def memberships(identity: str, cluster: Cluster) -> frozenset[str]:
    if identity.startswith("system:serviceaccount:"):
        parts = identity.split(":")
        namespace = parts[2] if len(parts) > 2 else "default"
        return frozenset(
            {
                identity,
                "group:system:authenticated",
                "group:system:serviceaccounts",
                f"group:system:serviceaccounts:{namespace}",
            }
        )
    if identity == "user:system:anonymous":
        return frozenset({identity, "group:system:unauthenticated"})
    if identity.startswith("user:"):
        return frozenset({identity, "group:system:authenticated"})
    return frozenset({identity})


def effective_rules(cluster: Cluster) -> tuple[EffectiveRule, ...]:
    result: list[EffectiveRule] = []
    for binding in sorted(
        cluster.bindings,
        key=lambda item: (item.location.path, item.location.line, item.name),
    ):
        role = cluster.role(
            binding.role_ref.kind, binding.role_ref.name, binding.namespace
        )
        rules = resolved_rules(role, cluster.roles) if role else ()
        if (
            role is None
            and binding.role_ref.kind == "ClusterRole"
            and binding.role_ref.name == "cluster-admin"
        ):
            rules = (
                PolicyRule(
                    (WILDCARD,),
                    (WILDCARD,),
                    (WILDCARD,),
                    (),
                    (),
                    Location(
                        binding.location.path,
                        binding.location.line,
                        binding.location.document,
                    ),
                    0,
                ),
            )
        for subject in binding.subjects:
            for rule in rules:
                scope = "cluster" if binding.kind == "ClusterRoleBinding" else "namespace"
                namespace = "" if scope == "cluster" else binding.namespace
                for api_group in rule.api_groups or ("",):
                    for verb in rule.verbs:
                        for resource in rule.resources:
                            result.append(
                                EffectiveRule(
                                    subject=subject.identity,
                                    scope=scope,
                                    namespace=namespace,
                                    api_group=api_group,
                                    resource=resource,
                                    verb=verb,
                                    resource_names=rule.resource_names,
                                    non_resource_urls=(),
                                    source_role=f"{binding.role_ref.kind}/{binding.role_ref.name}",
                                    source_binding=f"{binding.kind}/{binding.name}",
                                    location=rule.location,
                                )
                            )
                        for url in rule.non_resource_urls:
                            result.append(
                                EffectiveRule(
                                    subject=subject.identity,
                                    scope=scope,
                                    namespace=namespace,
                                    api_group="",
                                    resource="",
                                    verb=verb,
                                    resource_names=(),
                                    non_resource_urls=(url,),
                                    source_role=f"{binding.role_ref.kind}/{binding.role_ref.name}",
                                    source_binding=f"{binding.kind}/{binding.name}",
                                    location=rule.location,
                                )
                            )
    result.append(
        EffectiveRule(
            subject="group:system:masters",
            scope="cluster",
            namespace="",
            api_group=WILDCARD,
            resource=WILDCARD,
            verb=WILDCARD,
            resource_names=(),
            non_resource_urls=(),
            source_role="kubernetes:system:masters",
            source_binding="kubernetes:bootstrap",
            location=Location("kubernetes", 0, 0),
        )
    )
    return tuple(
        sorted(
            result,
            key=lambda item: (
                item.subject,
                item.scope_label,
                item.source_role,
                item.location.path,
                item.location.line,
                item.verb,
                item.resource,
            ),
        )
    )


def visible_rules(
    rules: list[EffectiveRule], identity: str, cluster: Cluster
) -> list[EffectiveRule]:
    identities = memberships(identity, cluster)
    return [rule for rule in rules if rule.subject in identities]


def non_resource_match(pattern: str, url: str) -> bool:
    if pattern == WILDCARD:
        return True
    if pattern.endswith(WILDCARD):
        return url.startswith(pattern[:-1])
    return pattern == url


def find_capability(
    rules: list[EffectiveRule],
    identities: set[str],
    verb: str,
    resources: set[str],
    groups: set[str],
    *,
    namespace: str | None = None,
    cluster_only: bool = False,
    unrestricted: bool = False,
) -> EffectiveRule | None:
    for rule in rules:
        if rule.subject not in identities or rule.non_resource_urls:
            continue
        if cluster_only and rule.scope != "cluster":
            continue
        if namespace is not None and rule.scope != "cluster" and rule.namespace != namespace:
            continue
        if unrestricted and rule.resource_names and WILDCARD not in rule.resource_names:
            continue
        verb_ok = rule.verb in {verb, WILDCARD}
        resource_ok = rule.resource in resources or rule.resource == WILDCARD
        group_ok = rule.api_group in groups or rule.api_group == WILDCARD
        if verb_ok and resource_ok and group_ok:
            return rule
    return None
