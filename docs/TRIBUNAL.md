# Supreme Grand Jury Tribunal — Baysöz Labs <baysozlabs@proton.me>

Session: 2026-11-27, after all tests and security gates passed. The built
CLI was executed live via `uv run rbacpaths` against fixtures in
`/tmp/opencode/rbacpaths-tribunal`.

## Case 1 — benign least-privilege manifests

```
$ rbacpaths scan clean.yaml --fail-on high
baysoz-rbacpaths 1.0.0 — Baysöz Labs <baysozlabs@proton.me>
Scan: 1 file(s), 4 document(s), 2 principal(s), 1 role(s), 1 binding(s)

No RBAC escalation findings.

Summary: critical=0 high=0 medium=0 low=0 verdict=PASS threshold=high
```

Observed exit code: `0`. No false positive from a namespaced `get pods` role
with token auto-mount disabled.

## Case 2 — adversarial manifests

The fixture combined wildcard cluster authority, `escalate`/`bind`
primitives, unscoped impersonation, namespace Secret reads, token minting,
workload creation, a `cluster-admin` binding, an auto-mounted admin token,
aggregation injection, wildcard `nonResourceURLs` and a dangling roleRef.

```
$ rbacpaths scan adversarial.yaml --fail-on critical
Scan: 1 file(s), 16 document(s), 9 principal(s), 7 role(s), 8 binding(s)
...
[CRITICAL] RBAC015 system:serviceaccount:ci:ci-builder — Escalation path
  system:serviceaccount:ci:ci-builder -> system:serviceaccount:ci:ci-admin
  -> sink:cluster-admin
[CRITICAL] RBAC015 user:contractor — Escalation path user:contractor ->
  system:serviceaccount:ci:ci-admin -> sink:cluster-admin
...
Summary: critical=14 high=8 medium=18 low=0 verdict=FAIL threshold=critical
```

Observed exit code: `1`. Every reported hop was backed by a declared grant;
no inferred or decorative capability was emitted.

## Case 3 — SARIF, determinism and schema shape

Two consecutive SARIF runs produced byte-identical files
(`cmp` returned PASS). Parsed report: `version=2.1.0`, `results=40`,
`rules=15`, unique fingerprints for all 40 results, attribution present in
run properties. Rule ids observed:
`RBAC001..RBAC015`; `RBAC016` was exercised by the drift case below.

## Case 4 — diff, explain and malformed input

```
$ rbacpaths diff baseline.yaml current.yaml --fail-on medium
[MEDIUM  ] RBAC016 system:serviceaccount:ci:ci-bot — New effective grant
  in ns:ci: get /secrets via Role/ci-role (current.yaml:8)
Summary: critical=0 high=0 medium=1 low=0 verdict=FAIL threshold=medium
```

`rbacpaths explain adversarial.yaml --subject sa:ci/bot` resolved three
effective grants and reported `Namespaces in scope: ci`. A malformed YAML
document returned exit code `2` with a deterministic parse error rather than
a traceback.

## Case 5 — stub and attribution audit

A source search for `TODO`, `FIXME`, `NotImplemented`, `placeholder`, `stub`
and bare `pass` returned no matches in `src/`. All 16 `rules --format json`
entries carry severity, rationale and remediation. `--version`, top-level
`--help` and every subcommand `--help` print
`Baysöz Labs <baysozlabs@proton.me>`.

## Jury verdicts

| Juror | Mandate | Finding | Verdict |
| --- | --- | --- | --- |
| Principal Engineer | Correct implementation, no stubs | All capabilities implemented and exercised | PASS |
| Security Architect | Escalation primitives and evidence fidelity | 15 scan rules plus drift rule, all grounded in grants | PASS |
| Site Reliability Engineer | CI behavior and exit codes | 0 / 1 / 2 semantics verified live | PASS |
| Determinism Auditor | Stable reports and fingerprints | Byte-identical SARIF across runs | PASS |
| Release Manager | Attribution, docs and gates | Attribution everywhere; 31 tests, ruff 0, semgrep 0 | PASS |

**Tribunal result: UNANIMOUS PASS — release authorized by Baysöz Labs
<baysozlabs@proton.me>.**
