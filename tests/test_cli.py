"""Baysöz Labs <baysozlabs@proton.me> — CLI, SARIF and attribution tests."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from baysoz_rbacpaths import ATTRIBUTION, __version__
from baysoz_rbacpaths.analysis import analyze
from baysoz_rbacpaths.cli import build_parser, main
from baysoz_rbacpaths.diff import compare
from baysoz_rbacpaths.loader import load_cluster
from baysoz_rbacpaths.sarif import to_sarif

ROOT = Path(__file__).resolve().parents[1]


def write(tmp_path: Path, name: str, text: str) -> str:
    path = tmp_path / name
    path.write_text(text, encoding="utf-8")
    return str(path)


RISKY = """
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
"""

CLEAN = """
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
  kind: Role
  name: pod-reader
"""


def test_public_files_carry_attribution() -> None:
    ignored_parts = {
        ".git",
        ".venv",
        "__pycache__",
        ".pytest_cache",
        ".ruff_cache",
    }
    suffixes = {".py", ".md", ".toml", ".yml", ".yaml"}
    files = [
        path
        for path in ROOT.rglob("*")
        if path.is_file()
        and path.suffix in suffixes
        and not ignored_parts.intersection(path.parts)
    ]
    files.extend([ROOT / ".gitignore", ROOT / ".semgrepignore"])
    assert files
    for path in sorted(files):
        content = path.read_text(encoding="utf-8")
        assert "Baysöz Labs" in content, path
        assert "baysozlabs@proton.me" in content, path


def test_version_and_help_outputs_carry_attribution(capsys: pytest.CaptureFixture[str]) -> None:
    with pytest.raises(SystemExit) as exit_info:
        build_parser().parse_args(["--version"])
    assert exit_info.value.code == 0
    output = capsys.readouterr().out
    assert __version__ in output
    assert ATTRIBUTION in output

    for command in ("scan", "explain", "diff", "rules"):
        with pytest.raises(SystemExit) as exit_info:
            build_parser().parse_args([command, "--help"])
        assert exit_info.value.code == 0
        assert ATTRIBUTION in capsys.readouterr().out


def test_rules_output_carries_attribution(capsys: pytest.CaptureFixture[str]) -> None:
    assert main(["rules"]) == 0
    assert ATTRIBUTION in capsys.readouterr().out
    assert main(["rules", "--format", "json"]) == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["attribution"] == ATTRIBUTION
    assert len(payload["rules"]) == 16


def test_scan_exit_codes_and_text_output(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    clean = write(tmp_path, "clean.yaml", CLEAN)
    risky = write(tmp_path, "risky.yaml", RISKY)
    assert main(["scan", clean, "--fail-on", "critical"]) == 0
    assert "verdict=PASS" in capsys.readouterr().out
    assert main(["scan", risky, "--fail-on", "high"]) == 1
    output = capsys.readouterr().out
    assert "RBAC001" in output
    assert "verdict=FAIL" in output
    assert ATTRIBUTION in output
    assert main(["scan", risky, "--fail-on", "none"]) == 0
    capsys.readouterr()


def test_malformed_input_returns_usage_error(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    broken = write(tmp_path, "broken.yaml", "kind: Role\nmetadata:\n  name: [oops\n")
    assert main(["scan", broken]) == 2
    assert "error:" in capsys.readouterr().err


def test_explain_output_and_subject_normalization(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    path = write(tmp_path, "fixture.yaml", CLEAN)
    assert main(["explain", path, "--subject", "sa:ci/bot"]) == 0
    output = capsys.readouterr().out
    assert "Principal: system:serviceaccount:ci:bot" in output
    assert "pods" in output
    assert ATTRIBUTION in output
    assert main(["explain", path, "--subject", "bot", "--format", "json"]) == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["principal"] == "system:serviceaccount:ci:bot"
    assert payload["grants"]


def test_diff_detects_added_effective_permission(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    baseline = write(tmp_path, "baseline.yaml", CLEAN)
    current = write(
        tmp_path,
        "current.yaml",
        """
apiVersion: rbac.authorization.k8s.io/v1
kind: Role
metadata:
  name: pod-reader
  namespace: ci
rules:
  - apiGroups: [""]
    resources: ["pods", "secrets"]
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
  kind: Role
  name: pod-reader
""",
    )
    findings = compare(load_cluster([baseline]), load_cluster([current]))
    assert any(item.rule_id == "RBAC016" for item in findings)
    assert main(["diff", baseline, current, "--fail-on", "medium"]) == 1
    assert "RBAC016" in capsys.readouterr().out


def test_sarif_report_is_valid_stable_and_attributed(tmp_path: Path) -> None:
    cluster = load_cluster([write(tmp_path, "risky.yaml", RISKY)])
    findings = analyze(cluster)
    metadata = {"operation": "scan", "stats": {"files": 1}}
    first = to_sarif(findings, metadata)
    second = to_sarif(findings, metadata)
    assert first["version"] == "2.1.0"
    assert first["runs"][0]["results"]
    assert first["runs"][0]["properties"]["attribution"] == ATTRIBUTION
    assert first == second
    result = first["runs"][0]["results"][0]
    assert result["partialFingerprints"]["baysozRbacpaths/v1"]
    assert result["properties"]["attribution"] == ATTRIBUTION
    assert first["runs"][0]["tool"]["driver"]["rules"]


def test_cli_writes_sarif_to_output_file(tmp_path: Path) -> None:
    risky = write(tmp_path, "risky.yaml", RISKY)
    output = tmp_path / "results.sarif"
    assert (
        main(
            [
                "scan",
                risky,
                "--format",
                "sarif",
                "--output",
                str(output),
                "--fail-on",
                "none",
            ]
        )
        == 0
    )
    payload = json.loads(output.read_text(encoding="utf-8"))
    assert payload["version"] == "2.1.0"
    assert ATTRIBUTION in output.read_text(encoding="utf-8")
