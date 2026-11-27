"""Baysöz Labs <baysozlabs@proton.me> — domain model for RBAC manifests."""

from __future__ import annotations

from dataclasses import dataclass, field


@dataclass(frozen=True)
class Location:
    path: str
    line: int
    document: int

    def display(self) -> str:
        return f"{self.path}:{self.line}"


@dataclass(frozen=True)
class PolicyRule:
    api_groups: tuple[str, ...]
    resources: tuple[str, ...]
    verbs: tuple[str, ...]
    resource_names: tuple[str, ...]
    non_resource_urls: tuple[str, ...]
    location: Location
    index: int


@dataclass(frozen=True)
class Subject:
    kind: str
    name: str
    namespace: str = ""
    api_group: str = ""

    @property
    def identity(self) -> str:
        if self.kind == "ServiceAccount":
            return f"system:serviceaccount:{self.namespace}:{self.name}"
        if self.kind == "Group":
            return f"group:{self.name}"
        return f"user:{self.name}"

    def display(self) -> str:
        if self.kind == "ServiceAccount":
            return f"sa:{self.namespace}/{self.name}"
        if self.kind == "Group":
            return f"group:{self.name}"
        return f"user:{self.name}"


@dataclass(frozen=True)
class RoleRef:
    kind: str
    name: str


@dataclass(frozen=True)
class Binding:
    kind: str
    name: str
    namespace: str
    role_ref: RoleRef
    subjects: tuple[Subject, ...]
    location: Location


@dataclass(frozen=True)
class Role:
    kind: str
    name: str
    namespace: str
    labels: tuple[tuple[str, str], ...]
    rules: tuple[PolicyRule, ...]
    aggregation_selectors: tuple[dict[str, object], ...]
    location: Location

    @property
    def label_map(self) -> dict[str, str]:
        return dict(self.labels)


@dataclass(frozen=True)
class Workload:
    kind: str
    name: str
    namespace: str
    service_account: str
    automount_token: bool
    location: Location


@dataclass(frozen=True)
class TokenSecret:
    name: str
    namespace: str
    service_account: str
    location: Location


@dataclass
class Cluster:
    roles: list[Role] = field(default_factory=list)
    bindings: list[Binding] = field(default_factory=list)
    service_accounts: dict[str, str] = field(default_factory=dict)
    workloads: list[Workload] = field(default_factory=list)
    token_secrets: list[TokenSecret] = field(default_factory=list)
    namespaces: set[str] = field(default_factory=set)
    diagnostics: list[str] = field(default_factory=list)
    documents: int = 0
    files: int = 0

    def role(self, kind: str, name: str, namespace: str) -> Role | None:
        for role in self.roles:
            if role.kind != kind or role.name != name:
                continue
            if kind == "ClusterRole" or role.namespace == namespace:
                return role
        return None

    def principals(self) -> list[str]:
        values = set(self.service_accounts.values())
        values.update(workload.service_account for workload in self.workloads)
        for binding in self.bindings:
            for subject in binding.subjects:
                values.add(subject.identity)
        return sorted(values)


@dataclass(frozen=True)
class EffectiveRule:
    subject: str
    scope: str
    namespace: str
    api_group: str
    resource: str
    verb: str
    resource_names: tuple[str, ...]
    non_resource_urls: tuple[str, ...]
    source_role: str
    source_binding: str
    location: Location

    @property
    def scope_label(self) -> str:
        return "cluster" if self.scope == "cluster" else f"ns:{self.namespace}"

    def signature(self) -> tuple[str, ...]:
        return (
            self.subject,
            self.scope_label,
            self.api_group,
            self.resource,
            self.verb,
            ",".join(self.resource_names),
            ",".join(self.non_resource_urls),
            self.source_role,
            self.source_binding,
        )
