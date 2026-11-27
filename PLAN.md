# Plan — Baysöz Labs <baysozlabs@proton.me>

## Phase 1 — Selection

Inspect `existing-repos.json`, mine `gh search repos` and `gh search issues`,
exclude catalog redundancy, and choose a non-trivial devops-platform gap.
Completed: offline Kubernetes RBAC escalation-path analysis.

## Phase 2 — Implementation

1. Safe loader with deterministic path/document ordering and source locations.
2. Domain model, aggregation closure, membership expansion, effective grants.
3. Documented escalation rules with severity, evidence and remediation.
4. Bounded escalation-chain BFS and effective-permission diff.
5. Text, JSON and SARIF 2.1.0 renderers plus `scan`, `explain`, `diff`,
   `rules`, `--version` and `--help` CLI surfaces.

## Phase 3 — Documentation and packaging

`README.md`, `docs/MARKET_RESEARCH.md`, `docs/ARCHITECTURE.md`, `PLAN.md`,
`SECURITY.md`, `CHANGELOG.md`, MIT `LICENSE`, `pyproject.toml`, CI workflow,
`.gitignore`, `src/baysoz_rbacpaths/` and `tests/`. Every public file and CLI
help/version output attributes Baysöz Labs.

## Phase 4 — Zero-defect gates

```
uv venv
uv pip install -e .
uv pip install pytest
uv run pytest -q
ruff check --select E,F,W,S,B .
semgrep --config p/default --error .
```

All gates must report zero defects. Failures are fixed in code, never waived.

## Phase 5 — Supreme Grand Jury Tribunal

Execute the built CLI against adversarial fixture sets: aggregation injection,
cluster-admin via bind, impersonation, token minting, cross-namespace workload
selection, malformed YAML, duplicate objects, invalid roleRef and clean
baselines. Jurors verify detection correctness, evidence fidelity,
determinism and absence of stubs. Release requires unanimous PASS.

## Phase 6 — Publication and factory result

Create the public repository under `yazilimbaysoz-svg`, push the source, set
topics, and write strictly valid JSON to the designated factory result file.
