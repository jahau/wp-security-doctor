"""Tests for `compare`: snapshot comparison of two saved JSON reports."""

from __future__ import annotations

import copy
import json
import os
import random
import socket
import subprocess
from pathlib import Path
from typing import Any

import pytest
from conftest import config_php, make_core, write

from wp_security_doctor import __version__
from wp_security_doctor.cli import main
from wp_security_doctor.compare import (
    Classification,
    ReportError,
    compare,
    compare_files,
    parse_report,
    redact_credentials,
    render_comparison_json,
    render_comparison_text,
)
from wp_security_doctor.models import Severity

REPO = Path(__file__).resolve().parents[1]
EXAMPLES = REPO / "docs" / "examples" / "snapshot-comparison"
CATEGORIES = {"CORE": "core", "CONFIG": "config", "FILES": "files", "PERM": "permissions", "PLUGIN": "plugins"}


def finding(
    rule_id: str,
    status: str = "WARN",
    severity: str = "HIGH",
    *,
    locations: list[str] | None = None,
    title: str | None = None,
    basis: str = "observed",
) -> dict[str, Any]:
    return {
        "rule_id": rule_id,
        "title": title or f"Title of {rule_id}",
        "category": CATEGORIES.get(rule_id.split("-")[1], "scan"),
        "severity": severity,
        "status": status,
        "basis": basis,
        "locations": locations or [],
        "evidence": [],
        "explanation": "x",
        "remediation": "",
        "references": [],
    }


def report(
    findings: list[dict[str, Any]],
    *,
    checks: tuple[str, ...] = ("core", "config", "files"),
    scan_root: str = "/var/www/site",
    version: str = "0.3.0",
) -> dict[str, Any]:
    return {
        "schema_version": 1,
        "tool": {"name": "wp-security-doctor", "version": version},
        "target": {
            "scan_root": scan_root,
            "core_dir": ".",
            "layout": "standard",
            "wordpress_version": "6.6.2",
            "locale": None,
            "config_file": "wp-config.php",
            "content_dir": "wp-content",
        },
        "scan": {"checks": list(checks), "offline": True, "network_integrations": [], "read_only": True},
        "summary": {},
        "disclaimer": "x",
        "findings": findings,
    }


def cmp(base: dict[str, Any], head: dict[str, Any]):  # type: ignore[no-untyped-def]
    return compare(parse_report(base, "base report", "base.json"), parse_report(head, "head report", "head.json"))


def kinds(base: dict[str, Any], head: dict[str, Any]) -> dict[str, str]:
    return {e.identity: e.classification.value for e in cmp(base, head).entries}


def dump(tmp_path: Path, name: str, doc: Any) -> Path:
    path = tmp_path / name
    path.write_text(doc if isinstance(doc, str) else json.dumps(doc), encoding="utf-8")
    return path


# --------------------------------------------------------------------------- classification


def test_classifies_new_resolved_changed_and_unchanged() -> None:
    base = report(
        [
            finding("WPSD-CONFIG-002", "WARN", "MEDIUM"),
            finding("WPSD-FILES-001", locations=["wp-content/uploads/a.php"]),
            finding("WPSD-FILES-005", locations=["wp-config.php.bak"]),
            finding("WPSD-CORE-002", "PASS", "INFO"),
        ]
    )
    head = report(
        [
            finding("WPSD-CONFIG-002", "PASS", "INFO"),
            finding("WPSD-FILES-001", locations=["wp-content/uploads/a.php", "wp-content/uploads/b.php"]),
            finding("WPSD-FILES-005", locations=["wp-config.php.bak"]),
            finding("WPSD-CORE-002", "FAIL", "HIGH", basis="verified"),
            finding("WPSD-FILES-006"),
        ]
    )
    assert kinds(base, head) == {
        "WPSD-CORE-002": "new",
        "WPSD-FILES-006": "new",
        "WPSD-FILES-001": "changed",
        "WPSD-CONFIG-002": "resolved",
        "WPSD-FILES-005": "unchanged",
    }
    result = cmp(base, head)
    changed = next(e for e in result.entries if e.identity == "WPSD-FILES-001")
    assert changed.locations_added == ("wp-content/uploads/b.php",)
    assert changed.locations_removed == ()
    assert changed.worsened
    assert result.counts() == {"new": 2, "changed": 1, "resolved": 1, "unchanged": 1}
    assert result.open_counts() == {"base": 3, "head": 4}


def test_open_finding_absent_from_head_is_resolved_and_new_rule_is_new() -> None:
    base = report([finding("WPSD-FILES-007", "WARN", "MEDIUM")])
    head = report([finding("WPSD-FILES-008", "WARN", "MEDIUM")])
    assert kinds(base, head) == {"WPSD-FILES-007": "resolved", "WPSD-FILES-008": "new"}


def test_changed_severity_is_changed_and_only_an_increase_is_worse() -> None:
    up = cmp(report([finding("WPSD-FILES-003", severity="MEDIUM")]), report([finding("WPSD-FILES-003")]))
    (entry,) = up.entries
    assert entry.classification is Classification.CHANGED
    assert [(c.field, c.base, c.head) for c in entry.changes] == [("severity", "MEDIUM", "HIGH")]
    assert entry.worsened
    assert up.worsened(Severity.HIGH) == [entry]
    assert up.worsened(Severity.CRITICAL) == []
    assert up.worsened(None) == []

    down = cmp(report([finding("WPSD-FILES-003")]), report([finding("WPSD-FILES-003", severity="MEDIUM")]))
    (entry,) = down.entries
    assert entry.classification is Classification.CHANGED
    assert not entry.worsened
    assert down.worsened(Severity.INFO) == []


def test_status_changes_between_open_states() -> None:
    worse = cmp(report([finding("WPSD-CONFIG-008", "WARN")]), report([finding("WPSD-CONFIG-008", "FAIL")]))
    assert worse.entries[0].classification is Classification.CHANGED and worsened_ids(worse) == ["WPSD-CONFIG-008"]
    better = cmp(report([finding("WPSD-CONFIG-008", "FAIL")]), report([finding("WPSD-CONFIG-008", "WARN")]))
    assert better.entries[0].classification is Classification.CHANGED and worsened_ids(better) == []


def worsened_ids(result: Any) -> list[str]:
    return [e.identity for e in result.entries if e.worsened]


def test_unknown_and_skipped_are_never_counted_as_new_or_resolved() -> None:
    # A check that could not run is not a fix ...
    lost = cmp(report([finding("WPSD-CORE-002", "FAIL")]), report([finding("WPSD-CORE-002", "SKIPPED", "INFO")]))
    assert lost.entries[0].classification is Classification.CHANGED
    assert not lost.entries[0].worsened
    # ... and an open finding that was not evaluated before is a change, but a worse one.
    gained = cmp(report([finding("WPSD-CORE-002", "UNKNOWN", "INFO")]), report([finding("WPSD-CORE-002", "FAIL")]))
    assert gained.entries[0].classification is Classification.CHANGED
    assert gained.entries[0].worsened


def test_category_scanned_in_only_one_report_is_not_compared() -> None:
    base = report([finding("WPSD-FILES-001"), finding("WPSD-CONFIG-002")], checks=("config", "files"))
    head = report([finding("WPSD-CONFIG-002")], checks=("config",))
    result = cmp(base, head)
    assert [e.identity for e in result.entries] == ["WPSD-CONFIG-002"]
    assert result.not_compared == (("files", "base", 1),)
    assert result.compared_categories == ("config",)
    assert result.open_counts() == {"base": 1, "head": 1}
    assert "'files' was scanned only in the base report; 1 finding(s) not compared" in render_comparison_text(result)


def test_scan_error_findings_are_identified_by_title_and_other_duplicates_are_rejected() -> None:
    base = report([finding("WPSD-SCAN-002", "UNKNOWN", "INFO", title="Check 'core' failed to run")])
    head = report(
        [
            finding("WPSD-SCAN-002", "UNKNOWN", "INFO", title="Check 'core' failed to run"),
            finding("WPSD-SCAN-002", "UNKNOWN", "INFO", title="Check 'files' failed to run"),
        ]
    )
    result = kinds(base, head)
    assert result["WPSD-SCAN-002 [Check 'core' failed to run]"] == "unchanged"
    assert result["WPSD-SCAN-002 [Check 'files' failed to run]"] == "changed"
    with pytest.raises(ReportError, match=r"findings\[1\] repeats the identity WPSD-FILES-001"):
        parse_report(report([finding("WPSD-FILES-001"), finding("WPSD-FILES-001")]), "head report")


def test_truncated_location_lists_are_flagged() -> None:
    base = report([finding("WPSD-FILES-001", locations=["a.php", "... and 3 more"])])
    head = report([finding("WPSD-FILES-001", locations=["a.php", "b.php", "... and 4 more"])])
    (entry,) = cmp(base, head).entries
    assert entry.locations_truncated
    assert entry.locations_added == ("b.php",)
    assert "truncated" in render_comparison_text(cmp(base, head))


# --------------------------------------------------------------------------- determinism


def test_reordered_findings_and_locations_give_identical_output() -> None:
    findings = [
        finding("WPSD-CONFIG-002", "WARN", "MEDIUM"),
        finding("WPSD-FILES-001", locations=["wp-content/uploads/a.php", "wp-content/uploads/b.php"]),
        finding("WPSD-FILES-003", locations=["x.php:1 (eval)", "y.php:9 (eval)"]),
        finding("WPSD-CORE-002", "FAIL"),
        finding("WPSD-CONFIG-007", "PASS", "INFO"),
    ]
    base = report(findings[:3])
    head = report(findings[1:])
    expected_json = render_comparison_json(cmp(base, head))
    expected_text = render_comparison_text(cmp(base, head))
    rng = random.Random(4)
    for _ in range(5):
        b, h = copy.deepcopy(base), copy.deepcopy(head)
        for doc in (b, h):
            rng.shuffle(doc["findings"])
            for f in doc["findings"]:
                rng.shuffle(f["locations"])
        assert render_comparison_json(cmp(b, h)) == expected_json
        assert render_comparison_text(cmp(b, h)) == expected_text


def test_output_is_byte_identical_across_runs(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    base = dump(tmp_path, "base.json", report([finding("WPSD-FILES-001")]))
    head = dump(tmp_path, "head.json", report([finding("WPSD-FILES-001", "FAIL"), finding("WPSD-FILES-008")]))
    outputs = []
    for fmt in ("json", "json", "text", "text"):
        assert main(["compare", str(base), str(head), "--format", fmt, "--color", "never"]) == 0
        outputs.append(capsys.readouterr().out)
    assert outputs[0] == outputs[1] and outputs[2] == outputs[3]
    data = json.loads(outputs[0])
    assert [f["identity"] for f in data["findings"]] == ["WPSD-FILES-008", "WPSD-FILES-001"]


def test_json_output_structure(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    base = dump(tmp_path, "base.json", report([finding("WPSD-CONFIG-002", "WARN", "MEDIUM")]))
    head = dump(tmp_path, "head.json", report([finding("WPSD-CONFIG-002", "PASS", "INFO", title="WP_DEBUG is off")]))
    assert main(["compare", str(base), str(head), "--format", "json"]) == 0
    data = json.loads(capsys.readouterr().out)
    assert data["schema_version"] == 1 and data["kind"] == "wp-security-doctor-comparison"
    assert data["base"] == {
        "file": "base.json",
        "tool_version": "0.3.0",
        "wordpress_version": "6.6.2",
        "layout": "standard",
        "checks": ["core", "config", "files"],
    }
    assert data["summary"] == {
        "new": 0,
        "changed": 0,
        "resolved": 1,
        "unchanged": 0,
        "worsened": 0,
        "open": {"base": 1, "head": 0},
    }
    (entry,) = data["findings"]
    assert entry["classification"] == "resolved"
    assert entry["title"] == "Title of WPSD-CONFIG-002"  # the open finding's title, not the PASS wording
    assert entry["base"]["status"] == "WARN" and entry["head"]["status"] == "PASS"
    assert {c["field"] for c in entry["changes"]} == {"status", "severity"}


# --------------------------------------------------------------------------- validation


@pytest.mark.parametrize("value", ["missing", "", None])
def test_findings_without_identifier_are_rejected(
    value: Any, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    bad = finding("WPSD-FILES-001")
    if value == "missing":
        del bad["rule_id"]
    else:
        bad["rule_id"] = value
    doc = report([finding("WPSD-CONFIG-002"), bad])
    with pytest.raises(ReportError, match=r"findings\[1\] has no rule_id"):
        parse_report(doc, "head report")
    base = dump(tmp_path, "base.json", report([]))
    head = dump(tmp_path, "head.json", doc)
    assert main(["compare", str(base), str(head)]) == 2
    err = capsys.readouterr().err
    assert "head report head.json: findings[1] has no rule_id" in err


def mutate(path: str, value: Any) -> dict[str, Any]:
    doc = report([finding("WPSD-FILES-001")])
    target: Any = doc
    keys = path.split(".")
    for key in keys[:-1]:
        target = target[int(key)] if key.isdigit() else target[key]
    last: Any = int(keys[-1]) if keys[-1].isdigit() else keys[-1]
    if value is KeyError:
        del target[last]
    else:
        target[last] = value
    return doc


@pytest.mark.parametrize(
    ("doc", "message"),
    [
        ([], "is not a JSON object"),
        (mutate("schema_version", KeyError), "has no schema_version"),
        (mutate("schema_version", 2), "uses report schema_version 2"),
        (mutate("schema_version", "1"), "schema_version must be an integer"),
        (mutate("schema_version", True), "schema_version must be an integer"),
        (mutate("tool.name", "other-scanner"), "was not written by wp-security-doctor"),
        (mutate("tool", KeyError), "tool must be an object"),
        (mutate("scan.checks", []), "scan.checks must be a non-empty list"),
        (mutate("scan.checks", ["core", "core"]), "lists a check twice"),
        (mutate("target.scan_root", 5), "target.scan_root must be a string or null"),
        (mutate("findings", {}), "findings must be a list"),
        (mutate("findings.0", "WPSD-FILES-001"), r"findings\[0\] is not an object"),
        (mutate("findings.0.rule_id", "FILES-001"), r"findings\[0\]\.rule_id is not a WPSD rule ID"),
        (mutate("findings.0.status", "BROKEN"), r"findings\[0\]\.status must be one of PASS, WARN"),
        (mutate("findings.0.severity", "high"), r"findings\[0\]\.severity must be one of"),
        (mutate("findings.0.basis", 1), r"findings\[0\]\.basis must be one of"),
        (mutate("findings.0.locations", "a.php"), r"findings\[0\]\.locations must be a list of strings"),
        (mutate("findings.0.title", ""), r"findings\[0\]\.title must be a non-empty string"),
    ],
)
def test_invalid_reports_are_rejected(doc: Any, message: str) -> None:
    with pytest.raises(ReportError, match=message):
        parse_report(doc, "base report")


@pytest.mark.parametrize(
    ("content", "message"),
    [
        (b"{not json", r"not valid JSON \(line 1, column 2\)"),
        (b'{"schema_version": NaN}', r"not valid JSON \(NaN is not valid JSON\)"),
        (b'{"schema_version": 1, "schema_version": 1}', r"not valid JSON \(duplicate object key\)"),
        (b"\xff\xfe{\x00}\x00", "not valid UTF-8"),
        (b"[" * 100_000 + b"]" * 100_000, "not valid JSON"),
        (b"", r"not valid JSON \(line 1, column 1\)"),
    ],
)
def test_unreadable_report_files_are_rejected(tmp_path: Path, content: bytes, message: str) -> None:
    path = tmp_path / "broken.json"
    path.write_bytes(content)
    good = dump(tmp_path, "good.json", report([]))
    with pytest.raises(ReportError, match="head report broken.json: " + message):
        compare_files(good, path)


def test_missing_file_directory_and_scan_text_output_exit_2(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    good = dump(tmp_path, "good.json", report([]))
    text = dump(tmp_path, "scan.txt", "WP Security Doctor 0.3.0 - read-only WordPress audit\n")
    for other in (tmp_path / "missing.json", tmp_path, text):
        assert main(["compare", str(good), str(other)]) == 2
        assert "error: head report" in capsys.readouterr().err


def test_a_comparison_is_not_accepted_as_a_report(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    base = dump(tmp_path, "base.json", report([finding("WPSD-FILES-001")]))
    out = tmp_path / "diff.json"
    assert main(["compare", str(base), str(base), "--format", "json", "-o", str(out)]) == 0
    assert main(["compare", str(base), str(out)]) == 2
    assert "is the output of compare, not a scan report" in capsys.readouterr().err


def test_bom_is_accepted(tmp_path: Path) -> None:
    path = tmp_path / "bom.json"
    path.write_bytes(b"\xef\xbb\xbf" + json.dumps(report([finding("WPSD-FILES-001")])).encode())
    assert compare_files(path, path).counts()["unchanged"] == 1


# --------------------------------------------------------------------------- privacy and terminal safety


def test_scan_roots_absolute_paths_and_credentials_are_never_printed() -> None:
    win_root = "C:\\sites\\client-a"
    base = report(
        [
            finding(
                "WPSD-CONFIG-001",
                locations=["/var/www/wp-config.php"],
                title="Found https://admin:hunter2@example.test/x?token=abc123&page=2",
            )
        ],
        scan_root="/var/www/site",
    )
    head = report(
        [
            finding(
                "WPSD-CONFIG-001",
                locations=["C:\\sites\\wp-config.php", "D:\\backups\\other\\dump.sql"],
                title="Found https://admin:hunter2@example.test/x?token=abc123&page=2",
            )
        ],
        scan_root=win_root,
    )
    result = cmp(base, head)
    for text in (render_comparison_json(result), render_comparison_text(result)):
        for secret in ("hunter2", "abc123", "/var/www", "sites", "backups", "client-a"):
            assert secret not in text, secret
        assert "<abs-path>/dump.sql" in text
        assert "https://[REDACTED]@example.test/x?token=[REDACTED]&page=2" in text
    assert "different scan roots" in render_comparison_text(result)
    data = json.loads(render_comparison_json(result))
    assert data["same_scan_root"] is False
    assert data["findings"][0]["base"]["locations"] == ["<scan-root-parent>/wp-config.php"]
    assert "<scan-root-parent>/wp-config.php" in data["findings"][0]["head"]["locations"]
    # Same location after scrubbing: matched as unchanged, apart from the new absolute path.
    (entry,) = result.entries
    assert entry.locations_added == ("<abs-path>/dump.sql",)


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        ("https://user:pw@host/a", "https://[REDACTED]@host/a"),
        ("https://host/a?api_key=1&x=2", "https://host/a?api_key=[REDACTED]&x=2"),
        ("https://host/a?sig=abc", "https://host/a?sig=[REDACTED]"),
        ("password=hunter2, next", "password=[REDACTED], next"),
        ("token: abc", "token: [REDACTED]"),
        ("https://api.wordpress.org/core/checksums/1.0/?version=6.6.2&locale=en_US", None),
        ("Secret keys are weak: NONCE_SALT", None),
        ("value [REDACTED]", None),
    ],
)
def test_credential_redaction(text: str, expected: str | None) -> None:
    assert redact_credentials(text) == (text if expected is None else expected)


def test_terminal_output_escapes_control_characters() -> None:
    evil = "Title \x1b[2J\x1b]8;;http://x\x07 \u202egnp.php"
    base = report([])
    head = report([finding("WPSD-FILES-001", title=evil, locations=["a\x1b[31m.php"])])
    text = render_comparison_text(cmp(base, head))
    assert "\x1b" not in text and "\x07" not in text and "\u202e" not in text
    assert "\\x1b[2J" in text and "\\u202e" in text and "a\\x1b[31m.php" in text


def test_different_tool_versions_are_noted() -> None:
    text = render_comparison_text(cmp(report([], version="0.3.0"), report([], version="0.4.0")))
    assert "different tool versions" in text
    assert "No differences in the compared findings." in text


# --------------------------------------------------------------------------- CLI


def test_exit_codes_follow_fail_on(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    base = dump(tmp_path, "base.json", report([finding("WPSD-FILES-001")]))
    head = dump(
        tmp_path, "head.json", report([finding("WPSD-FILES-001"), finding("WPSD-CONFIG-002", "WARN", "MEDIUM")])
    )
    assert main(["compare", str(base), str(head)]) == 0  # default: never
    assert main(["compare", str(base), str(head), "--fail-on", "medium"]) == 1
    assert main(["compare", str(base), str(head), "--fail-on", "high"]) == 0
    assert main(["compare", str(head), str(base), "--fail-on", "info"]) == 0  # only resolved findings
    capsys.readouterr()
    with pytest.raises(SystemExit) as exc:
        main(["compare", str(base)])
    assert exc.value.code == 2


def test_output_file_and_refusal_to_overwrite_inputs(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    base = dump(tmp_path, "base.json", report([finding("WPSD-FILES-001")]))
    head = dump(tmp_path, "head.json", report([]))
    before = (base.read_bytes(), head.read_bytes())
    out = tmp_path / "diff.json"
    assert main(["compare", str(base), str(head), "--format", "json", "-o", str(out)]) == 0
    assert capsys.readouterr().out == ""
    assert json.loads(out.read_text(encoding="utf-8"))["summary"]["resolved"] == 1
    assert main(["compare", str(base), str(head), "-o", str(head)]) == 2
    assert "must not overwrite" in capsys.readouterr().err
    assert (base.read_bytes(), head.read_bytes()) == before


def test_compare_uses_no_network_and_no_processes(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    def forbidden(*_a: object, **_k: object) -> None:
        raise AssertionError("compare must not use the network or start processes")

    monkeypatch.setattr(socket, "socket", forbidden)
    monkeypatch.setattr(socket, "create_connection", forbidden)
    monkeypatch.setattr(subprocess, "Popen", forbidden)
    base = dump(tmp_path, "base.json", report([finding("WPSD-FILES-001")]))
    assert main(["compare", str(base), str(base)]) == 0
    assert "UNCHANGED 1" in capsys.readouterr().out


def test_end_to_end_with_real_scans(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    site = make_core(tmp_path / "site")
    write(site / "wp-config.php", config_php("define( 'WP_DEBUG', true );", hardened=False))
    write(site / "wp-content" / "uploads" / "old.php", "<?php echo 1;")
    reports = tmp_path / "reports"
    reports.mkdir()
    assert main(["scan", str(site), "--format", "json", "-o", str(reports / "base.json")]) == 1
    write(site / "wp-config.php", config_php("define( 'WP_DEBUG', false );", hardened=False))
    (site / "wp-content" / "uploads" / "old.php").unlink()
    write(site / "wp-content" / "uploads" / "x.php", "<?php eval(base64_decode('eA=='));")
    assert main(["scan", str(site), "--format", "json", "-o", str(reports / "head.json")]) == 1
    capsys.readouterr()

    assert main(["compare", str(reports / "base.json"), str(reports / "head.json"), "--format", "json"]) == 0
    out = capsys.readouterr().out
    assert str(site) not in out and site.as_posix() not in out
    by_id = {f["identity"]: f["classification"] for f in json.loads(out)["findings"]}
    assert by_id["WPSD-FILES-003"] == "new"
    assert by_id["WPSD-FILES-001"] == "changed"
    assert by_id["WPSD-CONFIG-002"] == "resolved"
    assert by_id["WPSD-CONFIG-008"] == "unchanged"
    assert "WPSD-SCAN-001" in by_id
    args = ["compare", str(reports / "base.json"), str(reports / "head.json"), "--fail-on", "high"]
    assert main(args) == 1


def test_scan_still_treats_a_bare_path_as_scan(wp: Path, capsys: pytest.CaptureFixture[str]) -> None:
    assert main([str(wp), "--format", "json"]) == 0
    assert json.loads(capsys.readouterr().out)["schema_version"] == 1


# --------------------------------------------------------------------------- examples


def test_examples_are_current() -> None:
    """docs/examples/snapshot-comparison is regenerated with UPDATE_EXAMPLES=1."""
    result = compare_files(EXAMPLES / "base-report.json", EXAMPLES / "head-report.json")
    outputs = {"comparison.txt": render_comparison_text(result), "comparison.json": render_comparison_json(result)}
    if os.environ.get("UPDATE_EXAMPLES") == "1":
        for name, actual in outputs.items():
            (EXAMPLES / name).write_text(actual, encoding="utf-8", newline="\n")
    # The examples record the version that generated them; the rest must match exactly.
    recorded = json.loads((EXAMPLES / "comparison.json").read_text(encoding="utf-8"))["tool"]["version"]
    for name, actual in outputs.items():
        expected = (EXAMPLES / name).read_text(encoding="utf-8")
        actual = actual.replace(f"WP Security Doctor {__version__} ", f"WP Security Doctor {recorded} ")
        actual = actual.replace(f'"version": "{__version__}"', f'"version": "{recorded}"')
        assert actual == expected, f"{name} is out of date; run UPDATE_EXAMPLES=1 pytest tests/test_compare.py"
