"""Standalone HTML reports: golden files, escaping, privacy, filters and compatibility."""

from __future__ import annotations

import base64
import hashlib
import json
import os
import re
import socket
import subprocess
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from html.parser import HTMLParser
from pathlib import Path
from typing import Any

import pytest
from conftest import DB_PASSWORD, SALTS, config_php, make_core, snapshot, write
from test_compare import EXAMPLES as COMPARE_EXAMPLES
from test_compare import cmp, dump, finding, report

from wp_security_doctor import __version__
from wp_security_doctor.cli import all_rules, main
from wp_security_doctor.compare import compare_files
from wp_security_doctor.context import ScanOptions
from wp_security_doctor.detect import Installation
from wp_security_doctor.html_report import _is_official, _t, render_comparison_html, render_html
from wp_security_doctor.models import Basis, Finding, Severity, Status
from wp_security_doctor.scanner import ScanReport, scan

SCAN_EXAMPLE = Path(__file__).resolve().parents[1] / "docs" / "examples" / "html-report" / "scan.html"
COMPARE_EXAMPLE = COMPARE_EXAMPLES / "comparison.html"
WHEN = datetime(2026, 12, 30, 9, 15, 0, tzinfo=timezone.utc)
VOID = {"meta", "input", "br", "link", "img", "hr"}
EVIL = "<script>alert(1)</script><img src=x onerror=alert(2)>\"' onmouseover='x' &amp; \u202egnp.php \x1b[2J"


@dataclass
class Element:
    tag: str
    attrs: dict[str, str]
    text: str = ""


@dataclass
class Page(HTMLParser):
    """Collects elements and checks that every tag is closed in order."""

    elements: list[Element] = field(default_factory=list)
    stack: list[Element] = field(default_factory=list)

    def __post_init__(self) -> None:
        super().__init__(convert_charrefs=True)

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        assert len({k for k, _ in attrs}) == len(attrs), f"duplicate attribute on <{tag}>"
        el = Element(tag, {k: v or "" for k, v in attrs})
        self.elements.append(el)
        if tag not in VOID:
            self.stack.append(el)

    def handle_endtag(self, tag: str) -> None:
        assert self.stack and self.stack[-1].tag == tag, f"unexpected </{tag}>"
        self.stack.pop()

    def handle_data(self, data: str) -> None:
        for el in self.stack:
            el.text += data

    def all(self, tag: str) -> list[Element]:
        return [e for e in self.elements if e.tag == tag]


def parse(text: str) -> Page:
    page = Page()
    page.feed(text)
    page.close()
    assert not page.stack, "unclosed elements"
    return page


def assert_self_contained(text: str) -> Page:
    """No external resource, no event handler, and a CSP that allows only the inline style and script."""
    assert text.startswith("<!DOCTYPE html>")
    assert text.isascii()
    page = parse(text)
    allowed = {"a", "article", "body", "button", "code", "dd", "div", "dl", "dt", "fieldset", "footer", "h1", "h2"}
    allowed |= {"h3", "head", "header", "html", "input", "label", "legend", "li", "main", "meta", "p", "script"}
    allowed |= {"section", "span", "style", "time", "title", "ul"}
    assert {e.tag for e in page.elements} <= allowed
    for el in page.elements:
        assert not [a for a in el.attrs if a.startswith("on") or a in ("src", "srcset", "style", "action")], el
        if "href" in el.attrs:
            assert el.tag == "a"
            href = el.attrs["href"]
            assert href == "#findings" or re.match(r"https://([a-z]+\.)*wordpress\.org/", href), href
    (style,), (script,) = page.all("style"), page.all("script")
    assert "url(" not in style.text and "@import" not in style.text
    assert not re.search(r"fetch|XMLHttp|innerHTML|eval|https?:|import", script.text)
    csp = next(e.attrs["content"] for e in page.all("meta") if e.attrs.get("http-equiv") == "Content-Security-Policy")
    assert csp.startswith("default-src 'none';") and "unsafe" not in csp
    for block in (style.text, script.text):
        digest = base64.b64encode(hashlib.sha256(block.encode()).digest()).decode()
        assert f"'sha256-{digest}'" in csp
    return page


def make_report(findings: list[Finding], root: Path = Path("/srv/client-site")) -> ScanReport:
    inst = Installation(root, root, "standard", "6.6.2", config_path=root / "wp-config.php")
    return ScanReport(inst, ScanOptions(), findings, scanned_at=WHEN)


def make_finding(status: Status = Status.WARN, severity: Severity = Severity.HIGH, **extra: Any) -> Finding:
    fields: dict[str, Any] = {"rule_id": "WPSD-FILES-001", "title": "Title", "category": "files", "explanation": "Why"}
    return Finding(**{**fields, **extra}, severity=severity, status=status, basis=Basis.OBSERVED)


def example_site(root: Path) -> Path:
    """Synthetic site with every status: FAIL, WARN, UNKNOWN, SKIPPED and PASS."""
    core = make_core(root / "public_html")
    extra = (
        "define( 'WP_DEBUG', getenv( 'APP_DEBUG' ) );\ndefine( 'WP_DEBUG_LOG', '/srv/private-host-name/debug.log' );"
    )
    write(
        root / "wp-config.php", config_php(extra, hardened=False, salts={**SALTS, "NONCE_SALT": "synthetic-weak-value"})
    )
    write(core / "wp-content" / "uploads" / "2024" / "05" / "shell me.php", "<?php eval(base64_decode('eA=='));")
    write(core / "wp-content" / "uploads" / f"{DB_PASSWORD}.php", "<?php")
    write(core / "wp-config.php.bak", "<?php // copy")
    write(core / "backup.sql", "-- dump")
    return core


# --------------------------------------------------------------------------- golden files


def check_golden(path: Path, actual: str) -> None:
    if os.environ.get("UPDATE_EXAMPLES") == "1":
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(actual, encoding="utf-8", newline="\n")
    expected = path.read_text(encoding="utf-8")
    recorded = re.search(r"<dt>Tool</dt><dd>WP Security Doctor ([^<]+)</dd>", expected)
    assert recorded
    actual = actual.replace(f"WP Security Doctor {__version__}<", f"WP Security Doctor {recorded[1]}<")
    assert actual == expected, f"{path.name} is out of date; run UPDATE_EXAMPLES=1 pytest tests/test_html.py"


def test_scan_example_is_current(tmp_path: Path) -> None:
    result = scan(example_site(tmp_path / "site"), ScanOptions(checks=("core", "config", "files")))
    assert {f.status for f in result.findings} == set(Status)
    result.scanned_at = WHEN
    text = render_html(result, all_rules())
    assert_self_contained(text)
    check_golden(SCAN_EXAMPLE, text)


def test_comparison_example_is_current() -> None:
    result = compare_files(COMPARE_EXAMPLES / "base-report.json", COMPARE_EXAMPLES / "head-report.json")
    text = render_comparison_html(result, all_rules(), WHEN)
    assert_self_contained(text)
    check_golden(COMPARE_EXAMPLE, text)


# --------------------------------------------------------------------------- content


def test_every_finding_field_is_rendered() -> None:
    f = make_finding(
        locations=["wp-content/uploads/a.php", "... and 3 more"],
        evidence=["2 file(s)"],
        remediation="Remove it.",
        references=["https://developer.wordpress.org/apis/wp-config-php/"],
    )
    page = assert_self_contained(render_html(make_report([f])))
    (article,) = page.all("article")
    assert article.attrs["data-status"] == "WARN" and article.attrs["data-severity"] == "HIGH"
    for text in (
        *("WARN", "HIGH", "WPSD-FILES-001", "Title", "wp-content/uploads/a.php", "... and 3 more", "2 file(s)"),
        *("observed", "Why", "Remove it.", "https://developer.wordpress.org/apis/wp-config-php/"),
    ):
        assert text in article.text, text
    (when,) = page.all("time")
    assert when.attrs["datetime"] == "2026-12-30T09:15:00Z" and when.text == "2026-12-30 09:15:00 UTC"


def test_timestamp_is_utc_and_missing_time_is_stated() -> None:
    result = make_report([])
    result.scanned_at = WHEN.astimezone(timezone(timedelta(hours=2)))
    assert "2026-12-30 09:15:00 UTC" in render_html(result)
    result.scanned_at = None
    text = render_html(result)
    assert "<dt>Scanned</dt><dd>not recorded</dd>" in text and "produced no findings" in text


def test_skipped_and_unknown_are_separate_from_passed_checks() -> None:
    findings = [make_finding(s, title=f"T-{s.value}") for s in Status]
    page = assert_self_contained(render_html(make_report(findings)))
    groups = {re.sub(r" \(.*", "", s.text.strip().splitlines()[0]): s.text for s in page.all("section")[1:]}
    assert list(groups) == ["Open findings", "No result", "Passed checks"]
    assert "T-FAIL" in groups["Open findings"] and "T-WARN" in groups["Open findings"]
    assert "T-UNKNOWN" in groups["No result"] and "T-SKIPPED" in groups["No result"]
    assert "These checks did not pass." in groups["No result"]
    titles = [e.text for e in page.all("h3")]
    assert "Could not decide: T-UNKNOWN" in titles and "Not checked: T-SKIPPED" in titles
    assert "T-PASS" in groups["Passed checks"]
    assert not re.search("T-(UNKNOWN|SKIPPED)", groups["Passed checks"])


def test_filters_cover_every_finding_and_are_labelled() -> None:
    findings = [make_finding(Status.FAIL, Severity.CRITICAL), make_finding(Status.PASS, Severity.INFO)]
    page = assert_self_contained(render_html(make_report(findings)))
    boxes = {(e.attrs["name"], e.attrs["value"]) for e in page.all("input")}
    assert boxes == {("status", "FAIL"), ("status", "PASS"), ("severity", "CRITICAL"), ("severity", "INFO")}
    for a in page.all("article"):
        assert {("status", a.attrs["data-status"]), ("severity", a.attrs["data-severity"])} <= boxes
    assert len(page.all("label")) == len(page.all("input"))
    assert [e.text for e in page.all("legend")] == ["Status", "Severity"]
    # Without JavaScript the controls stay hidden and nothing else is.
    assert [e.attrs.get("id") for e in page.elements if "hidden" in e.attrs] == ["filters"]
    assert page.all("html")[0].attrs["lang"] == "en" and len(page.all("h1")) == 1 and len(page.all("main")) == 1


# --------------------------------------------------------------------------- untrusted text


def test_scan_text_cannot_inject_markup() -> None:
    f = make_finding(
        rule_id=EVIL,
        title=EVIL,
        locations=[EVIL],
        evidence=[EVIL],
        explanation=EVIL,
        remediation=EVIL,
        references=[EVIL, "javascript:alert(1)", 'https://wordpress.org/"onclick="x'],
    )
    result = make_report([f])
    result.installation.version = EVIL
    result.installation.layout = EVIL
    result.network_used = [EVIL]
    text = render_html(result)
    page = assert_self_contained(text)
    assert len(page.all("script")) == 1 and not page.all("img")
    assert "\\u202e" in text and "\\x1b[2J" in text
    assert "<script>alert(1)" in page.all("article")[0].text  # visible as text
    assert all(e.attrs["href"].startswith(("#", "https://wordpress.org/")) for e in page.all("a"))


def test_comparison_text_cannot_inject_markup() -> None:
    base = report([finding("WPSD-FILES-001", title=EVIL, locations=[EVIL])])
    head = report(
        [finding("WPSD-FILES-001", title=EVIL, locations=["b" + EVIL]), finding("WPSD-CORE-002", title=EVIL)],
        version=EVIL,
    )
    head["target"]["wordpress_version"] = EVIL
    result = cmp(base, head)
    page = assert_self_contained(render_comparison_html(result, all_rules(), WHEN))
    assert len(page.all("script")) == 1 and len(page.all("article")) == 2


@pytest.mark.parametrize("text", ["\udce4.php", "a\nb", "ä€\U0001f600", "\x00", ""])
def test_unusual_text_is_ascii_and_encodable(text: str) -> None:
    out = _t(text)
    assert out.isascii() and "\n" not in out and "\x00" not in out
    parse(render_html(make_report([make_finding(title=text, locations=[text], evidence=[text])])))


@pytest.mark.parametrize(
    ("url", "ok"),
    [
        ("https://wordpress.org/documentation/", True),
        ("https://developer.wordpress.org/apis/", True),
        ("http://wordpress.org/", False),
        ("https://wordpress.org.example.test/", False),
        ("https://notwordpress.org/", False),
        ("https://user@wordpress.org/", False),
        ("https://example.test\\@wordpress.org/", False),
        ("https://wordpress.org:8443/", False),
        ("https://wordpress.org:x/", False),
        ("https://[wordpress.org/", False),
        ("javascript:alert(1)//wordpress.org", False),
        ("//wordpress.org/", False),
        ("https://wordpress.org/\n", False),
        ("", False),
    ],
)
def test_only_official_https_links_are_clickable(url: str, ok: bool) -> None:
    assert _is_official(url) is ok
    page = parse(render_html(make_report([make_finding(references=[url])])))
    assert len(page.all("a")) == (2 if ok else 1)


def test_registered_rules_keep_their_wording_and_links() -> None:
    findings = [
        make_finding(
            rule_id=r.rule_id, explanation=r.explanation, remediation=r.remediation, references=list(r.references)
        )
        for r in all_rules()
    ]
    page = assert_self_contained(render_html(make_report(findings), all_rules()))
    for rule, article in zip(all_rules(), page.all("article"), strict=True):
        assert rule.explanation in article.text and rule.remediation in article.text, rule.rule_id
        assert all(_is_official(r) and r in article.text for r in rule.references), rule.rule_id
    # The same path in any other text is data from the site and is removed.
    other = make_finding(explanation="Log: /var/log/wordpress/debug.log", remediation="See /home/acme/x.log")
    text = render_html(make_report([other]), all_rules())
    assert "/var/log" not in text and "/home/acme" not in text


def test_malformed_report_files_are_rejected_without_output(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    good = dump(tmp_path, "good.json", report([]))
    for name, change in {"status": {"status": "<b>"}, "title": {"title": 1}, "location": {"locations": [1]}}.items():
        bad = dump(tmp_path, f"{name}.json", report([{**finding("WPSD-FILES-001"), **change}]))
        out = tmp_path / f"{name}.html"
        assert main(["compare", str(good), str(bad), "--format", "html", "-o", str(out)]) == 2
        assert not out.exists()
    assert capsys.readouterr().out == ""


# --------------------------------------------------------------------------- privacy


def test_scan_leaves_out_secrets_and_absolute_paths(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    site = tmp_path / "client-host-name"
    core = example_site(site)
    code = main(["scan", str(core), "--format", "html"])
    assert code == 1
    text = capsys.readouterr().out
    assert_self_contained(text)
    for value in (DB_PASSWORD, *SALTS.values(), "synthetic_user", "private-host-name", "client-host-name"):
        assert value not in text, value
    for path in (tmp_path, site, core):
        assert str(path) not in text and path.as_posix() not in text
    assert "[REDACTED].php" in text and "&lt;scan-root-parent&gt;/wp-config.php" in text


def test_credentials_in_findings_are_redacted() -> None:
    f = make_finding(
        title="See https://admin:hunter2@example.test/x?token=abc123",
        evidence=["password=hunter2", "C:\\clients\\acme\\dump.sql", "/home/acme/backup.zip"],
    )
    text = render_html(make_report([f]))
    for value in ("hunter2", "abc123", "clients", "/home/acme"):
        assert value not in text, value
    assert "dump.sql" in text and "backup.zip" in text


# --------------------------------------------------------------------------- comparison


def test_comparison_groups_and_details() -> None:
    base = report(
        [
            finding("WPSD-CONFIG-002", "WARN", "MEDIUM"),
            finding("WPSD-FILES-001", locations=["wp-content/uploads/a.php"]),
            finding("WPSD-FILES-005", locations=["wp-config.php.bak"]),
            finding("WPSD-CORE-002", "FAIL"),
        ]
    )
    head = report(
        [
            finding("WPSD-CONFIG-002", "PASS", "INFO"),
            finding("WPSD-FILES-001", locations=["wp-content/uploads/b.php"]),
            finding("WPSD-FILES-005", locations=["wp-config.php.bak"]),
            finding("WPSD-CORE-002", "SKIPPED", "INFO", basis="none"),
            finding("WPSD-FILES-003"),
        ]
    )
    page = assert_self_contained(render_comparison_html(cmp(base, head), all_rules(), WHEN))
    by_rule = {re.search(r"WPSD-[A-Z]+-\d+", a.text)[0]: a for a in page.all("article")}  # type: ignore[index]
    assert {k: v.attrs["data-class"] for k, v in by_rule.items()} == {
        "WPSD-FILES-003": "new",
        "WPSD-FILES-001": "changed",
        "WPSD-CORE-002": "changed",  # a skipped check is not a resolved finding
        "WPSD-CONFIG-002": "resolved",
        "WPSD-FILES-005": "unchanged",
    }
    assert by_rule["WPSD-CORE-002"].attrs["data-status"] == "SKIPPED"
    assert "Added locationswp-content/uploads/b.php" in by_rule["WPSD-FILES-001"].text
    assert "Removed locationswp-content/uploads/a.php" in by_rule["WPSD-FILES-001"].text
    assert "worse than before" in by_rule["WPSD-FILES-001"].text
    assert "How to fix" in by_rule["WPSD-FILES-003"].text and "How to fix" not in by_rule["WPSD-CONFIG-002"].text
    boxes = {(e.attrs["name"], e.attrs["value"]) for e in page.all("input")}
    for a in by_rule.values():
        assert {(n, a.attrs[f"data-{n}"]) for n in ("class", "status", "severity")} <= boxes


def test_comparison_notes_and_absent_findings() -> None:
    base = report([finding("WPSD-FILES-001"), finding("WPSD-CONFIG-002")], version="0.3.0")
    head = report([], checks=("core", "files"), scan_root="/other/client-b", version="0.4.0")
    text = render_comparison_html(cmp(base, head), all_rules(), WHEN)
    page = assert_self_contained(text)
    assert page.all("article")[0].attrs["data-status"] == "ABSENT"
    for note in ("different scan roots", "different tool versions", "scanned only in the earlier report"):
        assert note in text
    assert "client-b" not in text and "/var/www" not in text
    empty = assert_self_contained(render_comparison_html(cmp(report([]), report([])), all_rules()))
    assert not empty.all("input") and "no findings to compare" in empty.all("main")[0].text


# --------------------------------------------------------------------------- CLI and compatibility


def test_html_scan_is_offline_read_only_and_keeps_exit_codes(
    tmp_path: Path, wp: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    def forbidden(*_a: object, **_k: object) -> None:
        raise AssertionError("no network and no processes")

    monkeypatch.setattr(socket, "socket", forbidden)
    monkeypatch.setattr(socket, "create_connection", forbidden)
    monkeypatch.setattr(subprocess, "Popen", forbidden)
    core = example_site(tmp_path / "bad")
    before = snapshot(tmp_path / "bad")
    out = tmp_path / "report.html"
    for level in ("high", "critical", "never"):
        codes = {
            fmt: main(["scan", str(core), "--format", fmt, "--fail-on", level, "-o", str(out)])
            for fmt in ("text", "json", "sarif", "html")
        }
        assert len(set(codes.values())) == 1, codes
    assert_self_contained(out.read_text(encoding="utf-8"))
    assert main(["scan", str(wp), "--format", "html", "-o", str(out)]) == 0
    assert main(["scan", str(core), "--format", "html", "-o", str(core / "report.html")]) == 2
    assert "must be outside" in capsys.readouterr().err
    assert snapshot(tmp_path / "bad") == before


def test_html_comparison_cli(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    base = dump(tmp_path, "base.json", report([]))
    head = dump(tmp_path, "head.json", report([finding("WPSD-FILES-001")]))
    args = ["compare", str(base), str(head), "--format", "html"]
    assert main(args) == 0
    assert_self_contained(capsys.readouterr().out)
    assert main([*args, "--fail-on", "high"]) == 1
    before = head.read_bytes()
    assert main([*args, "-o", str(head)]) == 2
    assert head.read_bytes() == before


def test_scan_time_is_not_added_to_json(wp: Path) -> None:
    result = scan(wp, ScanOptions(checks=("config",)))
    assert result.scanned_at is not None and result.scanned_at.tzinfo is timezone.utc
    assert "scanned_at" not in json.dumps(result.to_dict())
