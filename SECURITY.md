# Security Policy — Baysöz Labs <baysozlabs@proton.me>

## Scope

`baysoz-rbacpaths` is an offline analysis tool. It reads local manifest files
and writes reports. It does not require kubeconfig access, cloud credentials,
network egress, containers, databases or local model inference.

## Threat model

- Untrusted input content: malformed YAML, alias bombs, duplicate objects,
  invalid selectors and hostile resource names must produce deterministic
  errors or deterministic findings, never code execution. Parsing uses
  `yaml.compose_all` with `SafeLoader` and `SafeConstructor`.
- Untrusted path input: only explicitly supplied files/directories are read;
  the tool never expands glob patterns from manifest content.
- Report integrity: SARIF fingerprints and rule metadata are stable so CI
  diffs cannot be manipulated by output ordering.
- No secret handling: manifest contents may include Secret metadata, but the
  tool never emits Secret data values.

## Safe usage

Run against exported manifests in CI, not against production credentials.
Treat SARIF findings as policy evidence and gate merges with `--fail-on high`
or stricter. Keep `--max-depth` bounded when analyzing large catalogs.

## Vulnerability reporting

Report security issues privately to `baysozlabs@proton.me`. Include a minimal
manifest fixture, the command executed, the observed output and the expected
output. Please do not open public issues for unpatched vulnerabilities.

## Attribution

Security policy maintained by Baysöz Labs <baysozlabs@proton.me>.
