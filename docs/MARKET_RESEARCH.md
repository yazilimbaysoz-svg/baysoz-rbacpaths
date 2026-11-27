# Market Research — Baysöz Labs <baysozlabs@proton.me>

## Mandate

Select one deep, production-grade `devops-platform` primitive that is genuinely
missing from the existing Baysöz Labs catalog, is grounded in high-star
open-source ecosystems, and can be built offline with Python 3.13 + `uv`
without heavy services or local LLMs.

## Live GitHub evidence (2026-11-27)

`gh search repos --topic=devops --sort stars` returned 72,812-star
`nektos/act`, 23,883-star `getsops/sops`, 23,466-star `pranshuparmar/witr`,
24,708-star `argoproj/argo-cd` and 22,987-star `vectordotdev/vector`.
`--topic=observability` surfaced 81,667-star `netdata/netdata`, 25,924-star
`cilium/cilium` and 22,987-star `vectordotdev/vector`. `--topic=supply-chain`
surfaced 1,584-star `guacsec/guac`, 1,417-star `pypa/pip-audit`, 1,238-star
`sigstore/rekor` and 1,131-star `cdxgen/cdxgen`.

The decisive signal came from `gh search repos "rbac" --topic=kubernetes
--sort stars`: `cyberark/KubiScan` (1,438), `corneliusweig/rakkess` (1,407),
`liggitt/audit2rbac` (1,113), `alcideio/rbac-tool` (1,086),
`FairwindsOps/rbac-lookup` (983) and `aquasecurity/kubectl-who-can` (928).
These are non-toy, widely used tools, yet every one of them either requires a
live cluster, answers only point-in-time `who-can` questions, or visualizes
bindings without proving reachability between them.

An additional `gh search issues "RBAC escalation" --state open --sort
reactions` returned concrete 2026 production pain:

- `cloudnative-pg/cloudnative-pg` (2026-09-16): "Scope Secret RBAC to namespace
  level instead of cluster-wide".
- `opendatahub-io/workbenches-operator` (2026-06-25): "Follow up: harden Helm
  RBAC escalation allowlist against upstream ClusterRole drift".
- `platform-mesh/backlog` (2026-09-29): "Verify least-privilege access and
  RBAC escalation behaviour for kcp permission claims across workspace
  boundaries".
- `Hedronite/hedronetes-h3s` (2026-09-30): "H3S-AFRO-008: RBAC
  escalation/bind prevention is a bootstrap-admin stopgap".

The GitHub search API began returning HTTP 403 rate-limit responses after the
initial mining batch; the completed searches above are the evidence used.

## Ecosystem pain points

1. **Declared permissions are not enforced permissions.** Role aggregation,
   `ClusterRole` reuse inside `RoleBinding`, implicit groups such as
   `system:serviceaccounts:<ns>`, and the hardcoded `system:masters` group all
   change effective authority without changing the visible binding list.
2. **Escalation is a graph problem, not a lint problem.** A principal that can
   create workloads may select a richer service account; a principal with
   `bind` plus `create clusterrolebindings` can grant itself `cluster-admin`;
   token Secrets bridge identity boundaries. Single-object linters miss all of
   these chains.
3. **2026 guidance converged on escalation primitives.** Kubernetes RBAC good
   practices (updated 2026-08-18), GKE RBAC best practices (2026-10-22), the
   RBAC-ESCAPE bounded-verification paper (2026-10-19) and Red Hat Developer's
   2026-07-07 analysis all name `escalate`, `bind`, `impersonate`, Secret
   reads, workload creation, CSR approval and `nodes/proxy` as the real
   escalation surface. Emerging tools such as `kubesplaining` and
   `kube-chainsaw` validate the demand but depend on live snapshots or
   bespoke runtimes.
4. **CI needs deterministic evidence.** `sarif` upload is the standard path
   into GitHub code scanning. Findings require stable fingerprints and
   stable rule metadata, not probabilistic commentary.

## Redundancy audit against the existing catalog

The existing catalog already covers dependency-origin slopsquatting, cgroup
limits, CRI log framing, XMLDSig scope, tail sampling, freeze windows, metric
semantics, OAuth 2.1, OpenAPI breaks, eBPF CO-RE relocation, skill contracts,
SLSA provenance, CEL admission, pprof drift, archive confinement, Compose
readiness, SSRF, PostgreSQL DDL, trace continuity, GraphQL cost, Alertmanager
routing, CSP, MCP contracts, Python reachability, disruption budgets, PromQL,
NetworkPolicy, HTTP desync, BOLA, SLO burn-rate, Gateway API conflicts, JOSE,
Terraform blast radius, Collector config, ATR/Sigma parity, Actions lockfiles
and cardinality. None resolves **Kubernetes RBAC authorization graph
reachability with bounded escalation witnesses**. Terraform IAM blast radius
is a different authorization system; NetworkPolicy and admission control are
different control planes. This project is complementary, not redundant.

## Decision

Build `baysoz-rbacpaths`: an offline, deterministic Python 3.13 CLI that

- resolves declared Roles/ClusterRoles through aggregation rules and
  namespace-scoped bindings into effective grants;
- expands implicit memberships and the `system:masters` bootstrap group;
- applies 16 documented escalation rules with SARIF 2.1.0 output;
- performs bounded search over identity/capability edges and reports the
  shortest replayable escalation chain;
- diffs effective permissions between two manifest sets for CI drift gates.

It deliberately avoids network calls, cluster credentials, containers,
databases and model inference. Inputs are local YAML/JSON manifests; outputs
are deterministic text, JSON and SARIF.
