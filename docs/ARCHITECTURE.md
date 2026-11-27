# Architecture — Baysöz Labs <baysozlabs@proton.me>

## System shape

`baysoz-rbacpaths` is a single-process offline CLI. There are no services,
no cluster connections, no credentials and no model inference.

```
YAML/JSON files ──> loader ──> Cluster model ──> engine ──> analysis ──> report
                                    │              │            │
                                    │              │            ├─ text
                                    │              │            ├─ JSON
                                    │              │            └─ SARIF 2.1.0
                                    │              └─ effective rules + graph
                                    └─ principals, namespaces, token Secrets
```

## Modules

| Module | Responsibility |
| --- | --- |
| `loader.py` | Discover files, parse multi-document YAML/JSON with safe constructors, validate kinds and produce `Location` objects from YAML node marks. |
| `model.py` | Immutable values for `PolicyRule`, `Role`, `Binding`, `Subject`, `Workload`, `TokenSecret`, `EffectiveRule` and aggregate `Cluster`. |
| `engine.py` | Label-selector evaluation, cycle-safe aggregation closure, membership expansion, effective-grant materialization and capability lookup. |
| `analysis.py` | 16 escalation rules, binding/aggregation/token checks and bounded escalation-chain search. |
| `diff.py` | Set comparison of effective grant signatures plus new-chain detection. |
| `report.py`, `sarif.py` | Deterministic text, JSON and SARIF 2.1.0 serializers. |
| `cli.py` | `scan`, `explain`, `diff`, `rules`, `--version` and `--help`. |

## Resolution semantics

1. **Scoping.** `RoleBinding → Role` is namespace-local.
   `RoleBinding → ClusterRole` projects the cluster role's rules into the
   binding namespace only. `ClusterRoleBinding → ClusterRole` is global.
2. **Aggregation.** `aggregationRule.clusterRoleSelectors` are evaluated over
   `matchLabels` and `matchExpressions` (`In`, `NotIn`, `Exists`,
   `DoesNotExist`). The closure is computed with a visited key set, so
   self-referential or cyclic aggregation cannot recurse forever. Candidates
   are ordered by name and source path.
3. **Implicit membership.** A service account belongs to its exact identity,
   `system:authenticated`, `system:serviceaccounts` and
   `system:serviceaccounts:<ns>`. A normal user belongs to its identity and
   `system:authenticated`. `system:anonymous` belongs to
   `system:unauthenticated`. The hardcoded `system:masters` grant is modelled
   as a cluster-wide wildcard grant for that group only.
4. **Built-in `cluster-admin`.** When a `ClusterRoleBinding` references
   `cluster-admin` and no manifest declares it, the API server's built-in
   wildcard definition is synthesized so the binding is not silently missed.
5. **Resource matching.** `*` in `apiGroups`, `resources` or `verbs` matches
   everything. `resourceNames` constrains name-scoped capabilities; rules
   with `resourceNames` are treated as restricted for escalation purposes.
   `nonResourceURLs` support exact and trailing-`*` patterns.

## Escalation graph

Nodes are principal identities and four sinks: `sink:cluster-admin`,
`sink:credential-mint`, `sink:node-code-exec` and
`sink:identity-substitution`. Edges are derived only from resolved grants:

- unscoped `impersonate` → identity substitution and every declared service
  account;
- workload creation in namespace `n` → every service account in `n`;
- Secret read including a token Secret → that Secret's service account;
- cluster-wide Secret listing, token creation or CSR approval → credential
  minting;
- `nodes/proxy` → node code execution;
- `bind` + `create clusterrolebindings`, or `escalate` +
  `create clusterroles`, or cluster-wide wildcard authority → cluster admin.

BFS is bounded by `--max-depth` (default 4), uses lexicographically sorted
edges and reports the first multi-hop path to a sink. Single-hop capabilities
are already reported by their dedicated rule, so only chains of length two or
more become `RBAC015` findings. The emitted path is replayable evidence: every
hop names the grant that created it.

## Determinism and CI contract

- Files are discovered recursively and sorted by absolute path.
- Roles, bindings, workloads and rules are sorted before evaluation.
- Fingerprints are SHA-256 prefixes over rule id, subject, location and
  message; unchanged inputs produce unchanged SARIF.
- `--fail-on` selects the minimum severity that returns exit code 1;
  malformed input returns exit code 2.
- SARIF results include stable rule metadata, severity mapping, evidence,
  remediation and explicit Baysöz Labs attribution.

## Boundaries

The tool reasons about RBAC authority declared in manifests. It cannot know
admission-policy denials, cloud IAM overlays, live audit evidence or unscanned
roles; those limitations are stated in findings metadata rather than guessed.
It never contacts a cluster or the network.
