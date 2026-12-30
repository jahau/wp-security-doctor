"""File names that are not valid UTF-8 must not stop a report from being written."""

from __future__ import annotations

import json
import os
from pathlib import Path

import pytest
from conftest import write
from test_html import assert_self_contained, make_finding, make_report

from wp_security_doctor.cli import all_rules, main
from wp_security_doctor.compare import compare_files, render_comparison_json, render_comparison_text
from wp_security_doctor.html_report import render_html
from wp_security_doctor.report import render_json, render_text
from wp_security_doctor.sarif import render_sarif
from wp_security_doctor.undecodable import dump_json, escape_undecodable, path_bytes

BAD = "wp-content/uploads/photo\udcff.php"  # how Python represents the byte FF
SHOWN = "wp-content/uploads/photo\\xff.php"


@pytest.mark.parametrize(
    ("text", "shown", "raw"),
    [
        ("kuvä 🎉.php", "kuvä 🎉.php", "kuvä 🎉.php".encode()),
        ("a\udc80\udcff", "a\\x80\\xff", b"a\x80\xff"),
        ("a\ud800b", "a\\ud800b", b"a\xed\xa0\x80b"),  # only possible on Windows
    ],
)
def test_escaping(text: str, shown: str, raw: bytes) -> None:
    assert escape_undecodable(text) == shown
    assert json.loads(dump_json({text: [text]})) == {shown: [shown]}
    assert path_bytes(text) == raw


def test_every_format_can_be_written_as_utf8() -> None:
    report = make_report([make_finding(locations=[BAD], evidence=[f"see {BAD}"])])
    assert SHOWN in render_text(report).encode("utf-8").decode("utf-8")
    finding = json.loads(render_json(report).encode("utf-8"))["findings"][0]
    assert finding["locations"] == [SHOWN] and finding["evidence"] == [f"see {SHOWN}"]
    result = json.loads(render_sarif(report, all_rules()).encode("utf-8"))["runs"][0]["results"][0]
    uri = result["locations"][0]["physicalLocation"]["artifactLocation"]["uri"]
    assert uri == "wp-content/uploads/photo%FF.php"
    assert SHOWN in result["message"]["text"]
    assert SHOWN in assert_self_contained(render_html(report, all_rules())).all("html")[0].text


def test_compare_accepts_a_report_with_an_escaped_surrogate(tmp_path: Path) -> None:
    """json.dumps with its default settings writes such names as \\udcff, which is read back as a surrogate."""
    base = write(tmp_path / "base.json", json.dumps(make_report([]).to_dict()))
    head = write(tmp_path / "head.json", json.dumps(make_report([make_finding(locations=[BAD])]).to_dict()))
    comparison = compare_files(base, head)
    assert SHOWN in render_comparison_text(comparison).encode("utf-8").decode("utf-8")
    assert SHOWN in json.dumps(json.loads(render_comparison_json(comparison).encode("utf-8"))).replace("\\\\", "\\")


@pytest.mark.parametrize("fmt", ["text", "json", "sarif", "html"])
def test_scan_of_a_real_file(wp: Path, tmp_path: Path, capfdbinary: pytest.CaptureFixture[bytes], fmt: str) -> None:
    try:
        with open(os.path.join(os.fsencode(wp), b"wp-content", b"uploads", b"photo\xff.php"), "wb") as fh:
            fh.write(b"<?php")
    except (OSError, UnicodeError):
        pytest.skip("this file system accepts only valid Unicode names")
    out = tmp_path / "report"
    assert main(["scan", str(wp), "--format", fmt, "--output", str(out), "--fail-on", "never"]) == 0
    text = out.read_text(encoding="utf-8")
    assert ("photo%FF.php" if fmt == "sarif" else "photo\\xff.php") in text.replace("\\\\", "\\")
