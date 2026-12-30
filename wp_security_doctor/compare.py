"""Compare two saved JSON reports ("security snapshots") from ``scan --format json``.

The comparison only reads the two report files it is given. It never touches the scanned
installation, never scans anything and never uses the network.

Identity
--------
Every rule produces at most one finding per report, so a finding is identified by its
rule ID. The one exception is WPSD-SCAN-002 (one finding per crashed check category),
whose identity also includes the title, which names the category. Findings are matched
by identity, never by position, so the order of findings in a report does not matter.

Classification
--------------
*Open* means FAIL or WARN.

new        open in the head report; absent or PASS in the base report
resolved   open in the base report; PASS or absent in the head report
unchanged  present in both with the same status, severity, basis and locations
changed    everything else: a different status (including to or from UNKNOWN or
           SKIPPED), severity or basis, or added or removed locations

Evidence text is not compared: it contains counts (files scanned, entries indexed)
that differ between any two scans. A check category that only one report scanned is
not compared at all, because a missing finding there means "not scanned", not
"resolved".

Privacy
-------
Absolute paths (the scan roots and any other absolute path), credentials in URLs and
sensitive query parameters are removed from every string taken from a report. The
scan roots themselves are never printed; the output only says whether they differ.
"""

from __future__ import annotations

import json
import re
from collections import Counter
from collections.abc import Callable
from dataclasses import dataclass
from enum import Enum
from pathlib import Path, PurePath, PurePosixPath, PureWindowsPath
from typing import Any, TypeVar

from . import __version__
from .models import Basis, Finding, Severity, Status
from .sarif import _ABS_POSIX_RE, _ABS_WINDOWS_RE
from .undecodable import dump_json, escape_undecodable

REPORT_SCHEMA_VERSION = 1
COMPARISON_SCHEMA_VERSION = 1
MAX_REPORT_BYTES = 64 * 1024 * 1024
MAX_FINDINGS = 10_000
OPEN = (Status.FAIL, Status.WARN)
TITLED_RULES = frozenset({"WPSD-SCAN-002"})  # rules that may appear more than once per report

_RULE_ID_RE = re.compile(r"^WPSD-[A-Z]+-\d{3}$")
_CHECK_RE = re.compile(r"^[a-z][a-z0-9_-]{0,31}$")
_TRAILER_RE = re.compile(r"^\.\.\. and \d+ more$")
_URL_USERINFO_RE = re.compile(r"(?i)\b([a-z][a-z0-9+.-]*://)[^/\s@?#]+@")
_SENSITIVE_PARAM_RE = re.compile(
    r"(?i)([?&;][^=&;#\s]*(?:token|secret|pass|pwd|key|auth|sig|session|credential)[^=&;#\s]*=)[^&;#\s]+"
)
_SENSITIVE_ASSIGN_RE = re.compile(
    r"(?i)\b((?:password|passwd|pwd|secret|token|api[_-]?key|access[_-]?key|private[_-]?key)\s*[=:]\s*)"
    r"(?!\[REDACTED\])[^\s,;'\"]+"
)
_REDACTED = "[REDACTED]"


class ReportError(ValueError):
    """A report file that cannot be compared."""


_Fail = Callable[[str], ReportError]
_E = TypeVar("_E", bound=Enum)


class Classification(str, Enum):
    NEW = "new"
    CHANGED = "changed"
    RESOLVED = "resolved"
    UNCHANGED = "unchanged"


_CLASS_ORDER = {
    Classification.NEW: 0,
    Classification.CHANGED: 1,
    Classification.RESOLVED: 2,
    Classification.UNCHANGED: 3,
}


@dataclass(frozen=True)
class Snapshot:
    """One validated report, reduced to what the comparison needs."""

    name: str  # file name as given, for display
    tool_version: str
    wordpress_version: str | None
    layout: str | None
    checks: tuple[str, ...]
    scan_root: str | None  # compared, never printed
    findings: dict[str, Finding]  # identity -> finding (sanitised)

    def open_count(self, categories: set[str]) -> int:
        return sum(1 for f in self.findings.values() if f.status in OPEN and f.category not in categories)

    def to_dict(self) -> dict[str, Any]:
        return {
            "file": self.name,
            "tool_version": self.tool_version,
            "wordpress_version": self.wordpress_version,
            "layout": self.layout,
            "checks": list(self.checks),
        }


@dataclass(frozen=True)
class FieldChange:
    field: str
    base: str | None
    head: str | None


@dataclass(frozen=True)
class Entry:
    identity: str
    classification: Classification
    base: Finding | None
    head: Finding | None
    changes: tuple[FieldChange, ...]
    locations_added: tuple[str, ...]
    locations_removed: tuple[str, ...]
    locations_truncated: bool

    @property
    def shown(self) -> Finding:
        """The finding whose title and severity represent this entry."""
        if self.classification is Classification.RESOLVED or self.head is None:
            assert self.base is not None
            return self.base
        return self.head

    @property
    def worsened(self) -> bool:
        """True if the head report has a new or worse open finding here."""
        h, b = self.head, self.base
        if h is None or h.status not in OPEN:
            return False
        if self.classification is Classification.NEW:
            return True
        if self.classification is not Classification.CHANGED:
            return False
        if b is None or b.status not in OPEN:
            return True
        return (
            h.severity.rank > b.severity.rank
            or (b.status is Status.WARN and h.status is Status.FAIL)
            or bool(self.locations_added)
        )

    def sort_key(self) -> tuple[int, int, str]:
        return (_CLASS_ORDER[self.classification], -self.shown.severity.rank, self.identity)

    def to_dict(self) -> dict[str, Any]:
        f = self.shown
        return {
            "identity": self.identity,
            "rule_id": f.rule_id,
            "category": f.category,
            "title": f.title,
            "classification": self.classification.value,
            "worsened": self.worsened,
            "base": _side(self.base),
            "head": _side(self.head),
            "changes": [{"field": c.field, "base": c.base, "head": c.head} for c in self.changes],
            "locations_added": list(self.locations_added),
            "locations_removed": list(self.locations_removed),
            "locations_truncated": self.locations_truncated,
        }


def _side(f: Finding | None) -> dict[str, Any] | None:
    if f is None:
        return None
    return {
        "status": f.status.value,
        "severity": f.severity.value,
        "basis": f.basis.value,
        "title": f.title,
        "locations": list(f.locations),
    }


@dataclass(frozen=True)
class Comparison:
    base: Snapshot
    head: Snapshot
    entries: tuple[Entry, ...]
    compared_categories: tuple[str, ...]
    not_compared: tuple[tuple[str, str, int], ...]  # (category, only_in, findings skipped)

    @property
    def same_scan_root(self) -> bool:
        return self.base.scan_root == self.head.scan_root

    def counts(self) -> dict[str, int]:
        c = Counter(e.classification for e in self.entries)
        return {k.value: c.get(k, 0) for k in Classification}

    def open_counts(self) -> dict[str, int]:
        skipped = {cat for cat, _, _ in self.not_compared}
        return {"base": self.base.open_count(skipped), "head": self.head.open_count(skipped)}

    def worsened(self, threshold: Severity | None) -> list[Entry]:
        """Worsened entries whose head severity is at least ``threshold`` (None: never)."""
        if threshold is None:
            return []
        return [e for e in self.entries if e.worsened and e.head is not None and e.head.severity.rank >= threshold.rank]

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema_version": COMPARISON_SCHEMA_VERSION,
            "kind": "wp-security-doctor-comparison",
            "tool": {"name": "wp-security-doctor", "version": __version__},
            "base": self.base.to_dict(),
            "head": self.head.to_dict(),
            "same_scan_root": self.same_scan_root,
            "compared_categories": list(self.compared_categories),
            "not_compared": [{"category": c, "only_in": side, "findings": n} for c, side, n in self.not_compared],
            "summary": {
                **self.counts(),
                "worsened": sum(1 for e in self.entries if e.worsened),
                "open": self.open_counts(),
            },
            "findings": [e.to_dict() for e in self.entries],
        }


# --------------------------------------------------------------------------- loading


class _JsonValueError(ValueError):
    pass


def _no_duplicate_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for key, value in pairs:
        if key in out:
            raise _JsonValueError("duplicate object key")
        out[key] = value
    return out


def _reject_constant(name: str) -> Any:
    raise _JsonValueError(f"{name} is not valid JSON")


def load_report(path: Path, label: str) -> Snapshot:
    """Read and validate one report file. ``label`` is "base" or "head"."""
    name = path.name or str(path)
    where = f"{label} report {name}"
    try:
        with path.open("rb") as fh:
            data = fh.read(MAX_REPORT_BYTES + 1)
    except OSError as exc:
        raise ReportError(f"{where}: cannot read the file ({exc.strerror or type(exc).__name__})") from None
    if len(data) > MAX_REPORT_BYTES:
        raise ReportError(f"{where}: larger than {MAX_REPORT_BYTES // (1024 * 1024)} MiB")
    try:
        text = data.decode("utf-8-sig")
    except UnicodeDecodeError:
        raise ReportError(f"{where}: not valid UTF-8") from None
    try:
        doc = json.loads(text, object_pairs_hook=_no_duplicate_keys, parse_constant=_reject_constant)
    except _JsonValueError as exc:
        raise ReportError(f"{where}: not valid JSON ({exc})") from None
    except json.JSONDecodeError as exc:
        raise ReportError(f"{where}: not valid JSON (line {exc.lineno}, column {exc.colno})") from None
    except RecursionError:
        raise ReportError(f"{where}: not valid JSON (nested too deeply)") from None
    return parse_report(doc, where, name)


def parse_report(doc: object, where: str, name: str = "") -> Snapshot:
    """Validate a decoded report document and build a sanitised snapshot."""

    def fail(message: str) -> ReportError:
        return ReportError(f"{where}: {message}")

    if not isinstance(doc, dict):
        raise fail("is not a JSON object")
    if doc.get("kind") == "wp-security-doctor-comparison":
        raise fail("is the output of compare, not a scan report (create reports with scan --format json)")
    if "schema_version" not in doc:
        raise fail("has no schema_version; it is not a wp-security-doctor JSON report (create one with --format json)")
    version = doc["schema_version"]
    if type(version) is not int:
        raise fail("schema_version must be an integer")
    if version != REPORT_SCHEMA_VERSION:
        raise fail(
            f"uses report schema_version {version}; this version of wp-security-doctor compares "
            f"schema_version {REPORT_SCHEMA_VERSION} only"
        )
    tool = _object(doc, "tool", fail)
    if tool.get("name") != "wp-security-doctor":
        raise fail("was not written by wp-security-doctor (tool.name)")
    tool_version = _string(tool, "version", "tool.version", fail)
    target = _object(doc, "target", fail)
    scan = _object(doc, "scan", fail)
    checks = scan.get("checks")
    if not isinstance(checks, list) or not checks or not all(isinstance(c, str) and _CHECK_RE.match(c) for c in checks):
        raise fail("scan.checks must be a non-empty list of check names")
    if len(set(checks)) != len(checks):
        raise fail("scan.checks lists a check twice")
    scan_root = _optional_string(target, "scan_root", "target.scan_root", fail)
    scrub = _Sanitiser(scan_root)
    raw_findings = doc.get("findings")
    if not isinstance(raw_findings, list):
        raise fail("findings must be a list")
    if len(raw_findings) > MAX_FINDINGS:
        raise fail(f"has more than {MAX_FINDINGS} findings")
    findings = [_finding(raw, i, fail, scrub) for i, raw in enumerate(raw_findings)]
    by_identity: dict[str, Finding] = {}
    for i, f in enumerate(findings):
        identity = finding_identity(f)
        if identity in by_identity:
            raise fail(
                f"findings[{i}] repeats the identity {identity}; findings cannot be matched between reports "
                "unless each rule appears once"
            )
        by_identity[identity] = f
    return Snapshot(
        name=name,
        tool_version=scrub(tool_version),
        wordpress_version=_optional_string(target, "wordpress_version", "target.wordpress_version", fail),
        layout=_optional_string(target, "layout", "target.layout", fail),
        checks=tuple(checks),
        scan_root=scan_root,
        findings=by_identity,
    )


def finding_identity(f: Finding) -> str:
    """Stable identity used to match findings between two reports."""
    return f"{f.rule_id} [{f.title}]" if f.rule_id in TITLED_RULES else f.rule_id


def _finding(raw: object, index: int, fail: _Fail, scrub: _Sanitiser) -> Finding:
    where = f"findings[{index}]"
    if not isinstance(raw, dict):
        raise fail(f"{where} is not an object")
    rule_id = raw.get("rule_id")
    if rule_id is None or rule_id == "":
        raise fail(f"{where} has no rule_id; findings cannot be matched between reports without a stable identifier")
    if not isinstance(rule_id, str) or not _RULE_ID_RE.match(rule_id):
        raise fail(f"{where}.rule_id is not a WPSD rule ID")
    return Finding(
        rule_id=rule_id,
        title=scrub(_string(raw, "title", f"{where}.title", fail)),
        category=_string(raw, "category", f"{where}.category", fail),
        severity=_enum(Severity, raw, "severity", where, fail),
        status=_enum(Status, raw, "status", where, fail),
        basis=_enum(Basis, raw, "basis", where, fail),
        explanation="",
        locations=sorted({scrub(x) for x in _string_list(raw, "locations", where, fail)}),
        evidence=[scrub(x) for x in _string_list(raw, "evidence", where, fail)],
    )


def _object(doc: dict[str, Any], key: str, fail: _Fail) -> dict[str, Any]:
    value = doc.get(key)
    if not isinstance(value, dict):
        raise fail(f"{key} must be an object")
    return value


def _string(obj: dict[str, Any], key: str, where: str, fail: _Fail) -> str:
    value = obj.get(key)
    if not isinstance(value, str) or not value:
        raise fail(f"{where} must be a non-empty string")
    return value


def _optional_string(obj: dict[str, Any], key: str, where: str, fail: _Fail) -> str | None:
    value = obj.get(key)
    if value is not None and not isinstance(value, str):
        raise fail(f"{where} must be a string or null")
    return value


def _string_list(obj: dict[str, Any], key: str, where: str, fail: _Fail) -> list[str]:
    value = obj.get(key, [])
    if not isinstance(value, list) or not all(isinstance(x, str) for x in value):
        raise fail(f"{where}.{key} must be a list of strings")
    return value


def _enum(enum: type[_E], obj: dict[str, Any], key: str, where: str, fail: _Fail) -> _E:
    value = obj.get(key)
    allowed = [str(m.value) for m in enum]
    if not isinstance(value, str) or value not in allowed:
        raise fail(f"{where}.{key} must be one of {', '.join(allowed)}")
    return enum(value)


class _Sanitiser:
    """Removes absolute paths and credentials from text taken from a report."""

    def __init__(self, scan_root: str | None) -> None:
        pairs: list[tuple[str, str]] = []
        if scan_root:
            flavour: type[PurePath] = (
                PureWindowsPath if re.match(r"^(?:[A-Za-z]:|\\\\)", scan_root) or "\\" in scan_root else PurePosixPath
            )
            root = flavour(scan_root)
            for path, label in ((root, "<scan-root>"), (root.parent, "<scan-root-parent>")):
                for form in {str(path), path.as_posix()}:
                    if len(form.rstrip("/\\")) > 2:  # never a bare "/" or drive root
                        pairs.append((form, label))
        # Longest first, so the scan root wins over its parent. The path after a known prefix is
        # rewritten with forward slashes, so Windows and POSIX reports produce the same text.
        self._known = [
            (re.compile(re.escape(form) + r"(?P<rest>[\\/][^\s'\"`,;)]*)?"), label)
            for form, label in sorted(pairs, key=lambda p: len(p[0]), reverse=True)
        ]

    def __call__(self, text: str) -> str:
        for pattern, label in self._known:
            text = pattern.sub(_prefix_replacer(label), text)
        text = _ABS_WINDOWS_RE.sub(lambda m: "<abs-path>/" + m.group("last"), text)
        text = _ABS_POSIX_RE.sub(lambda m: "<abs-path>/" + m.group("last"), text)
        return redact_credentials(text)


def _prefix_replacer(label: str) -> Callable[[re.Match[str]], str]:
    def replace(match: re.Match[str]) -> str:
        return label + (match.group("rest") or "").replace("\\", "/")

    return replace


def redact_credentials(text: str) -> str:
    """Replace URL user info, sensitive query parameters and ``password=...`` style values."""
    text = _URL_USERINFO_RE.sub(lambda m: m.group(1) + _REDACTED + "@", text)
    text = _SENSITIVE_PARAM_RE.sub(lambda m: m.group(1) + _REDACTED, text)
    return _SENSITIVE_ASSIGN_RE.sub(lambda m: m.group(1) + _REDACTED, text)


# --------------------------------------------------------------------------- comparing


def compare(base: Snapshot, head: Snapshot) -> Comparison:
    base_checks, head_checks = set(base.checks), set(head.checks)
    only_in = dict.fromkeys(base_checks - head_checks, "base") | dict.fromkeys(head_checks - base_checks, "head")
    skipped: Counter[str] = Counter()
    entries: list[Entry] = []
    for identity in sorted(set(base.findings) | set(head.findings)):
        b, h = base.findings.get(identity), head.findings.get(identity)
        either = h if h is not None else b
        assert either is not None
        if either.category in only_in:
            skipped[either.category] += 1
            continue
        entries.append(_entry(identity, b, h))
    entries.sort(key=Entry.sort_key)
    return Comparison(
        base=base,
        head=head,
        entries=tuple(entries),
        compared_categories=tuple(sorted(base_checks & head_checks)),
        not_compared=tuple((c, only_in[c], skipped[c]) for c in sorted(only_in)),
    )


def _entry(identity: str, b: Finding | None, h: Finding | None) -> Entry:
    changes = []
    for name in ("status", "severity", "basis"):
        bv = getattr(b, name).value if b is not None else None
        hv = getattr(h, name).value if h is not None else None
        if bv != hv:
            changes.append(FieldChange(name, bv, hv))
    base_locs = set(b.locations) if b is not None else set()
    head_locs = set(h.locations) if h is not None else set()
    truncated = any(_TRAILER_RE.match(x) for x in base_locs | head_locs)
    added = tuple(sorted(x for x in head_locs - base_locs if not _TRAILER_RE.match(x)))
    removed = tuple(sorted(x for x in base_locs - head_locs if not _TRAILER_RE.match(x)))

    b_open = b is not None and b.status in OPEN
    h_open = h is not None and h.status in OPEN
    if h_open and not b_open and (b is None or b.status is Status.PASS):
        kind = Classification.NEW
    elif b_open and not h_open and (h is None or h.status is Status.PASS):
        kind = Classification.RESOLVED
    elif b is not None and h is not None and not changes and base_locs == head_locs:
        kind = Classification.UNCHANGED
    else:
        kind = Classification.CHANGED
    return Entry(identity, kind, b, h, tuple(changes), added, removed, truncated)


def compare_files(base_path: Path, head_path: Path) -> Comparison:
    return compare(load_report(base_path, "base"), load_report(head_path, "head"))


# --------------------------------------------------------------------------- rendering


def render_comparison_json(comparison: Comparison) -> str:
    return dump_json(comparison.to_dict())


_COLORS = {
    Classification.NEW: "\033[1;31m",
    Classification.CHANGED: "\033[33m",
    Classification.RESOLVED: "\033[32m",
    Classification.UNCHANGED: "\033[2m",
}
_RESET = "\033[0m"
_BOLD = "\033[1m"
MAX_LOCATIONS_SHOWN = 10


def terminal_safe(text: str) -> str:
    """Escape control and other non-printable characters (including bidi overrides)."""
    text = escape_undecodable(text)
    if text.isprintable():
        return text
    out = []
    for ch in text:
        if ch.isprintable():
            out.append(ch)
        elif ord(ch) < 0x100:
            out.append(f"\\x{ord(ch):02x}")
        elif ord(ch) < 0x10000:
            out.append(f"\\u{ord(ch):04x}")
        else:
            out.append(f"\\U{ord(ch):08x}")
    return "".join(out)


def render_comparison_text(comparison: Comparison, color: bool = False) -> str:
    def c(code: str, text: str) -> str:
        return f"{code}{text}{_RESET}" if color else text

    s = terminal_safe
    base, head = comparison.base, comparison.head
    lines = [
        c(_BOLD, f"WP Security Doctor {__version__}") + " - snapshot comparison (reads two saved reports)",
        f"Base     {s(base.name)} ({_describe(base)})",
        f"Head     {s(head.name)} ({_describe(head)})",
        "Compared " + (", ".join(comparison.compared_categories) or "no common check categories"),
    ]
    notes = []
    if not comparison.same_scan_root:
        notes.append("The reports were taken from different scan roots.")
    if base.tool_version != head.tool_version:
        notes.append("The reports were written by different tool versions; rule wording may differ.")
    for category, side, count in comparison.not_compared:
        notes.append(f"'{s(category)}' was scanned only in the {side} report; {count} finding(s) not compared.")
    if any(e.locations_truncated for e in comparison.entries if e.classification is not Classification.UNCHANGED):
        notes.append("Some location lists were truncated in a report; differences beyond them are not visible.")
    lines += [f"Note     {n}" for n in notes]
    lines.append("")

    changed = [e for e in comparison.entries if e.classification is not Classification.UNCHANGED]
    for e in changed:
        lines += _entry_block(e, c)
    if not changed:
        lines += ["No differences in the compared findings.", ""]
    counts = comparison.counts()
    lines.append(
        c(_BOLD, "Summary  ") + "  ".join(f"{c(_COLORS[k], k.value.upper())} {counts[k.value]}" for k in Classification)
    )
    opened = comparison.open_counts()
    lines.append(f"Open     base {opened['base']}  head {opened['head']}  (FAIL/WARN findings in compared categories)")
    return "\n".join(lines) + "\n"


def _describe(snapshot: Snapshot) -> str:
    s = terminal_safe
    return (
        f"wp-security-doctor {s(snapshot.tool_version)}, WordPress {s(snapshot.wordpress_version or 'unknown')}, "
        f"checks: {','.join(snapshot.checks)}"
    )


def _state(f: Finding | None, side: str) -> str:
    if f is None:
        return f"not in the {side} report"
    if f.status is Status.PASS:
        return "PASS"
    return f"{f.status.value} {f.severity.value} ({f.basis.value})"


def _entry_block(e: Entry, c: Callable[[str, str], str]) -> list[str]:
    s = terminal_safe
    f = e.shown
    label = e.classification.value.upper().ljust(10)
    out = [f"{c(_COLORS[e.classification], label)} {f.severity.value:<8} {f.rule_id}  {c(_BOLD, s(f.title))}"]
    ind = " " * 4
    if e.classification is not Classification.NEW:
        out.append(f"{ind}{'Was':<11} {_state(e.base, 'base')}")
    out.append(f"{ind}{'Now':<11} {_state(e.head, 'head')}")
    if e.classification is Classification.NEW:
        assert e.head is not None
        out += _locations("Location", [x for x in e.head.locations if not _TRAILER_RE.match(x)])
    elif e.classification is Classification.CHANGED:
        out += _locations("Added", list(e.locations_added))
        out += _locations("Removed", list(e.locations_removed))
    out.append("")
    return out


def _locations(label: str, items: list[str]) -> list[str]:
    ind = " " * 4
    shown = items[:MAX_LOCATIONS_SHOWN]
    out = [f"{ind}{label if i == 0 else '':<11} {terminal_safe(x)}" for i, x in enumerate(shown)]
    if len(items) > len(shown):
        out.append(f"{ind}{'':<11} ... {len(items) - len(shown)} more (use --format json)")
    return out
