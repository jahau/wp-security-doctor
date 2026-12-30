"""Standalone HTML reports for ``scan`` and ``compare``.

The output is one self-contained document: inline CSS, one small inline script for the
filters, no external resources. A Content-Security-Policy with hashes for exactly that
style and script blocks everything else, including any network request. Without
JavaScript the filters stay hidden and every finding is shown.

Privacy
-------
The page is meant to be passed on, so it uses the same rules as ``compare``: findings are
already secret-redacted by the scanner, and absolute paths (the scan root and any other),
credentials in URLs and ``password=...`` style values are removed from every string.

Untrusted text
--------------
File names, plugin headers and report files are attacker-controlled. Every value goes
through :func:`_t`, which makes control characters and bidirectional overrides visible,
escapes HTML and writes non-ASCII characters as character references. The document is
therefore plain ASCII and survives any output encoding. Links are made only for HTTPS
URLs on wordpress.org; anything else is shown as text.
"""

from __future__ import annotations

import base64
import hashlib
import html
from collections import Counter
from collections.abc import Callable, Iterable, Sequence
from datetime import datetime, timezone
from urllib.parse import urlsplit

from . import __version__
from .compare import _TRAILER_RE, OPEN, Classification, Comparison, Entry, Snapshot, _Sanitiser, terminal_safe
from .models import Finding, Rule, Severity, Status
from .scanner import DISCLAIMER, ScanReport

NOT_IN_REPORT = "ABSENT"  # comparison filter value for findings missing from the later report

_STYLE = """
:root {
  color-scheme: light dark;
  --bg: #f5f6f8; --card: #ffffff; --text: #1d2329; --muted: #505a64; --line: #cdd3da; --link: #0b57a4;
  --fail: #a3201a; --fail-bg: #fdeceb; --warn: #704700; --warn-bg: #fff2d3; --unknown: #55368f; --unknown-bg: #f0eafb;
  --skipped: #46505a; --skipped-bg: #e9edf1; --pass: #1b6131; --pass-bg: #e4f4e8;
}
@media screen and (prefers-color-scheme: dark) {
  :root {
    --bg: #14181c; --card: #1e2429; --text: #e6eaee; --muted: #a9b4bf; --line: #3b454f; --link: #8cc2ff;
    --fail: #ffb4ae; --fail-bg: #4a1d1a; --warn: #ffd68a; --warn-bg: #463206; --unknown: #d3c0ff; --unknown-bg: #352657;
    --skipped: #cbd4dc; --skipped-bg: #323b44; --pass: #a5e0b5; --pass-bg: #173d23;
  }
}
* { box-sizing: border-box; }
body { margin: 0; background: var(--bg); color: var(--text); font: 1rem/1.5 system-ui, sans-serif; }
header, main, footer { max-width: 60rem; margin: 0 auto; padding: 0 1rem; }
header { padding-top: 1.5rem; }
footer { padding-bottom: 2rem; color: var(--muted); }
h1 { font-size: 1.6rem; line-height: 1.25; margin: 0 0 .5rem; }
h2 { font-size: 1.25rem; margin: 2rem 0 .25rem; }
h3 { font-size: 1.05rem; line-height: 1.35; margin: .4rem 0 .6rem; }
h1, h3, dd, li, p { overflow-wrap: anywhere; }
p { margin: .5rem 0; }
a { color: var(--link); }
a:focus-visible, input:focus-visible, button:focus-visible { outline: 3px solid var(--link); outline-offset: 2px; }
.skip { position: absolute; left: -999rem; }
.skip:focus { left: 1rem; top: .5rem; background: var(--card); padding: .5rem; }
.muted { color: var(--muted); }
dl { display: grid; grid-template-columns: minmax(6rem, 9rem) minmax(0, 1fr); gap: .3rem 1rem; margin: .5rem 0; }
dt { color: var(--muted); }
dd { margin: 0; }
dd ul { margin: 0; padding: 0; list-style: none; }
code { font: .9em/1.45 ui-monospace, Consolas, monospace; }
.counts { display: flex; flex-wrap: wrap; gap: .5rem; padding: 0; margin: 1rem 0; list-style: none; }
.controls, .finding, .note { background: var(--card); border: 1px solid var(--line); border-radius: .5rem; }
.controls { padding: .5rem 1rem 1rem; margin: 1.5rem 0 0; }
.controls fieldset { border: 0; padding: 0; margin: .5rem 0; }
.controls legend { padding: 0; font-weight: 600; }
.controls label { display: inline-block; padding: .25rem 0; margin-right: 1rem; }
.controls button { font: inherit; padding: .25rem .75rem; }
.note { padding: .5rem 1rem; margin: 1rem 0; }
.finding { padding: .75rem 1rem; margin: .75rem 0; border-left-width: .4rem; }
.tag { display: inline-block; border: 1px solid; border-radius: .25rem; padding: 0 .5rem; font-size: .85rem;
  font-weight: 700; }
.rule { margin-left: .5rem; }
.fail, .new { color: var(--fail); background: var(--fail-bg); }
.warn, .changed { color: var(--warn); background: var(--warn-bg); }
.unknown { color: var(--unknown); background: var(--unknown-bg); }
.skipped, .unchanged { color: var(--skipped); background: var(--skipped-bg); }
.pass, .resolved { color: var(--pass); background: var(--pass-bg); }
.edge-fail, .edge-new { border-left-color: var(--fail); }
.edge-warn, .edge-changed { border-left-color: var(--warn); }
.edge-unknown { border-left-color: var(--unknown); border-left-style: dashed; }
.edge-skipped { border-left-color: var(--skipped); border-left-style: dotted; }
.edge-pass, .edge-resolved { border-left-color: var(--pass); }
[hidden] { display: none !important; }
@media (max-width: 34rem) { dl { grid-template-columns: 1fr; gap: 0; } dd { margin-bottom: .5rem; } }
@page { margin: 15mm; }
@media print {
  :root { color-scheme: light; --bg: #ffffff; font-size: 9pt; }
  header, main, footer { max-width: none; padding: 0; }
  .controls, .skip { display: none; }
  h2, h3 { break-after: avoid; }
  .finding, .note { break-inside: avoid; }
  a { color: inherit; }
}
"""

_SCRIPT = """
(function () {
  "use strict";
  var controls = document.getElementById("filters");
  var status = document.getElementById("shown");
  if (!controls || !status) { return; }
  var boxes = Array.prototype.slice.call(controls.querySelectorAll("input[type=checkbox]"));
  var items = Array.prototype.slice.call(document.querySelectorAll(".finding"));
  var groups = Array.prototype.slice.call(document.querySelectorAll("main section.group"));
  function apply() {
    var off = {};
    boxes.forEach(function (box) { if (!box.checked) { off[box.name + "=" + box.value] = true; } });
    var shown = 0;
    items.forEach(function (item) {
      var hide = ["class", "status", "severity"].some(function (name) {
        return off[name + "=" + item.getAttribute("data-" + name)];
      });
      item.hidden = hide;
      if (!hide) { shown += 1; }
    });
    groups.forEach(function (group) {
      var total = group.querySelectorAll(".finding").length;
      var left = group.querySelectorAll(".finding:not([hidden])").length;
      group.hidden = left === 0;
      group.querySelector(".count").textContent = left === total ? String(total) : left + " of " + total;
    });
    status.textContent = shown === items.length
      ? "Showing all " + items.length + " findings."
      : "Filtered: showing " + shown + " of " + items.length + " findings.";
  }
  controls.addEventListener("change", apply);
  document.getElementById("reset").addEventListener("click", function () {
    boxes.forEach(function (box) { box.checked = true; });
    apply();
  });
  controls.hidden = false;
  apply();
}());
"""


def _csp_hash(source: str) -> str:
    return "'sha256-" + base64.b64encode(hashlib.sha256(source.encode("ascii")).digest()).decode("ascii") + "'"


_CSP = (
    f"default-src 'none'; style-src {_csp_hash(_STYLE)}; script-src {_csp_hash(_SCRIPT)}; "
    "base-uri 'none'; form-action 'none'"
)


def _t(text: str) -> str:
    """Escape untrusted text for element content and quoted attributes; the result is ASCII."""
    return html.escape(terminal_safe(text), quote=True).encode("ascii", "xmlcharrefreplace").decode("ascii")


def _is_official(url: str) -> bool:
    if not url.isprintable() or any(c in url for c in " \\"):
        return False
    try:
        parts = urlsplit(url)
        host, port = parts.hostname or "", parts.port
    except ValueError:
        return False
    return (
        parts.scheme == "https"
        and port is None
        and "@" not in parts.netloc
        and (host == "wordpress.org" or host.endswith(".wordpress.org"))
    )


def _link(url: str) -> str:
    text = _t(url)
    return f'<a href="{text}" rel="noopener noreferrer">{text}</a>' if _is_official(url) else f"<code>{text}</code>"


def _time(value: datetime | None) -> str:
    if value is None:
        return "not recorded"
    utc = value.astimezone(timezone.utc)
    return f'<time datetime="{utc:%Y-%m-%dT%H:%M:%SZ}">{utc:%Y-%m-%d %H:%M:%S} UTC</time>'


def _row(label: str, value: str) -> str:
    """One <dt>/<dd> pair; ``value`` is already escaped markup."""
    return f"<dt>{label}</dt><dd>{value}</dd>\n" if value else ""


def _list(items: Iterable[str]) -> str:
    lines = [f"<li>{x}</li>" for x in items]
    return "<ul>" + "".join(lines) + "</ul>" if lines else ""


def _codes(items: Iterable[str]) -> str:
    return _list(_t(x) if _TRAILER_RE.match(x) else f"<code>{_t(x)}</code>" for x in items)


def _tag(value: str) -> str:
    return f'<span class="tag {value.lower()}">{value.upper()}</span>'


def _counts(counts: Sequence[tuple[str, int]], label: str) -> str:
    items = "".join(f"<li>{_tag(name)} {n}</li>" for name, n in counts)
    return f'<ul class="counts" aria-label="{label}">{items}</ul>\n'


def _filter(name: str, legend: str, options: Sequence[tuple[str, str, int]]) -> str:
    boxes = "".join(
        f'<label><input type="checkbox" name="{name}" value="{value}" checked autocomplete="off"> {label} ({n})</label>'
        for value, label, n in options
        if n
    )
    return f"<fieldset><legend>{legend}</legend>{boxes}</fieldset>\n" if boxes else ""


def _severity_options(severities: Iterable[Severity]) -> list[tuple[str, str, int]]:
    counts = Counter(severities)
    ordered = sorted(Severity, key=lambda s: -s.rank)
    return [(s.value, s.value, counts[s]) for s in ordered]


def _controls(filters: str) -> str:
    if not filters:
        return ""
    return (
        '<section class="controls" id="filters" aria-label="Filter findings" hidden>\n'
        f'{filters}<button type="button" id="reset">Show all</button>\n</section>\n'
        '<p id="shown" role="status"></p>\n'
    )


def _group(title: str, description: str, articles: Sequence[str]) -> str:
    if not articles:
        return ""
    return (
        f'<section class="group">\n<h2>{title} (<span class="count">{len(articles)}</span>)</h2>\n'
        f'<p class="muted">{description}</p>\n' + "".join(articles) + "</section>\n"
    )


def _page(title: str, header: str, main: str, footer: str) -> str:
    return (
        '<!DOCTYPE html>\n<html lang="en">\n<head>\n<meta charset="utf-8">\n'
        f'<meta http-equiv="Content-Security-Policy" content="{_CSP}">\n'
        '<meta name="viewport" content="width=device-width, initial-scale=1">\n'
        '<meta name="referrer" content="no-referrer">\n<meta name="robots" content="noindex">\n'
        f"<title>{title}</title>\n<style>{_STYLE}</style>\n</head>\n<body>\n"
        '<a class="skip" href="#findings">Skip to findings</a>\n'
        f'<header>\n<h1>{title}</h1>\n{header}</header>\n<main id="findings">\n{main}</main>\n'
        f"<footer>\n{footer}</footer>\n<script>{_SCRIPT}</script>\n</body>\n</html>\n"
    )


_PRIVACY_NOTE = (
    "<p>Absolute paths, configuration secrets and credentials in URLs are left out. Relative file names, plugin names "
    "and version numbers are included: read the report before you share it.</p>\n"
)

# --------------------------------------------------------------------------- scan


def render_html(report: ScanReport, rules: Iterable[Rule] = ()) -> str:
    """Render a finished scan as a standalone HTML document.

    ``rules`` are the registered rules. Their own wording contains example paths such as
    ``/var/log/wordpress/debug.log``, which is advice and not data from the site, so
    explanations and remediations that match it exactly are not scrubbed.
    """
    inst = report.installation
    scrub = _Sanitiser(str(inst.scan_root))
    own_texts = {text for r in rules for text in (r.explanation, r.remediation)}
    counts = report.counts()
    worst = report.worst()
    config = scrub(inst.rel(inst.config_path)) if inst.config_path else "not found"
    header = "<dl>\n"
    header += _row("Scanned", _time(report.scanned_at))
    header += _row("WordPress", f"{_t(scrub(inst.version or 'unknown version'))}, {_t(inst.layout)} layout")
    header += _row("Core", f"<code>{_t(scrub(inst.core_rel))}</code>")
    header += _row(
        "Configuration", f"<code>{_t(config)}</code>" + (" (parent directory)" if inst.config_outside_root else "")
    )
    content = scrub(inst.rel(inst.content_dir)) if inst.content_dir else "not found"
    header += _row("Content", f"<code>{_t(content)}</code>")
    header += _row("Checks", _t(", ".join(report.options.checks)))
    header += _row("Network", _t("not used" if not report.network_used else ", ".join(report.network_used)))
    header += _row("Highest severity", f"{worst.value} (FAIL and WARN findings)" if worst else "no open findings")
    header += _row("Tool", f"WP Security Doctor {_t(__version__)}")
    header += "</dl>\n" + _counts([(s.value, counts[s.value]) for s in _STATUS_ORDER], "Findings by status")

    def articles(*statuses: Status) -> list[str]:
        return [_finding(f, scrub, own_texts) for f in report.findings if f.status in statuses]

    main = _controls(
        _filter("status", "Status", [(s.value, s.value, counts[s.value]) for s in _STATUS_ORDER])
        + _filter("severity", "Severity", _severity_options(f.severity for f in report.findings))
    )
    main += _group(
        "Open findings",
        "FAIL is a confirmed problem. WARN needs a person to review it.",
        articles(Status.FAIL, Status.WARN),
    )
    main += _group(
        "No result",
        "These checks did not pass. UNKNOWN means the check ran but could not decide. SKIPPED means it did not run.",
        articles(Status.UNKNOWN, Status.SKIPPED),
    )
    main += _group("Passed checks", "These checks ran and found nothing.", articles(Status.PASS))
    if not report.findings:
        main += "<p>The scan produced no findings.</p>\n"
    footer = f'<p class="note">{_t(DISCLAIMER)}</p>\n{_PRIVACY_NOTE}<p>The scan did not modify any files.</p>\n'
    return _page("WordPress security audit", header, main, footer)


_STATUS_ORDER = sorted(Status, key=lambda s: s.rank)
# Rule titles state the problem ("WP_DEBUG is enabled"), which an undecided check has not established.
_TITLE_PREFIX = {Status.UNKNOWN: "Could not decide: ", Status.SKIPPED: "Not checked: "}


def _finding(f: Finding, scrub: Callable[[str], str], own_texts: set[str]) -> str:
    def advice(text: str) -> str:
        return _t(text if text in own_texts else scrub(text))

    status = f.status.value
    prefix = "" if f.category == "scan" else _TITLE_PREFIX.get(f.status, "")
    body = _row("Location", _codes(scrub(x) for x in f.locations))
    body += _row("Evidence", _list(_t(scrub(x)) for x in f.evidence))
    body += _row("Basis", f.basis.value)
    body += _row("Why it matters", advice(f.explanation))
    body += _row("How to fix", advice(f.remediation))
    body += _row("Documentation", _list(_link(scrub(x)) for x in f.references))
    return (
        f'<article class="finding edge-{status.lower()}" data-status="{status}" data-severity="{f.severity.value}">\n'
        f'<div>{_tag(status)} {f.severity.value}<code class="rule">{_t(f.rule_id)}</code></div>\n'
        f"<h3>{prefix}{_t(scrub(f.title))}</h3>\n<dl>\n{body}</dl>\n</article>\n"
    )


# --------------------------------------------------------------------------- compare

_CLASS_GROUPS = (
    (Classification.NEW, "New", "Open now. Passed or not reported in the earlier scan."),
    (
        Classification.CHANGED,
        "Changed",
        "Status, severity, basis or locations differ. A check that gave no result is listed here, not as resolved.",
    ),
    (Classification.RESOLVED, "Resolved", "Open in the earlier scan. Passed or no longer reported now."),
    (Classification.UNCHANGED, "Unchanged", "Same status, severity, basis and locations in both scans."),
)


def render_comparison_html(
    comparison: Comparison, rules: Iterable[Rule] = (), created_at: datetime | None = None
) -> str:
    """Render a comparison as a standalone HTML document.

    ``rules`` supplies remediation and documentation links, which a comparison does not carry.
    """
    base, head = comparison.base, comparison.head
    by_id = {r.rule_id: r for r in rules}
    counts, opened = comparison.counts(), comparison.open_counts()
    header = "<dl>\n"
    header += _row("Compared", _time(created_at))
    header += _row("Earlier scan", _describe(base))
    header += _row("Later scan", _describe(head))
    header += _row("Categories", _t(", ".join(comparison.compared_categories) or "no common check categories"))
    header += _row("Open findings", f"{opened['base']} earlier, {opened['head']} later (FAIL and WARN)")
    header += _row("Tool", f"WP Security Doctor {_t(__version__)}")
    header += "</dl>\n" + _counts([(k.value, counts[k.value]) for k, _, _ in _CLASS_GROUPS], "Findings by change")
    notes = ["Saved scan reports do not record when the scan ran, so this page cannot show it."]
    if not comparison.same_scan_root:
        notes.append("The reports were taken from different scan roots.")
    if base.tool_version != head.tool_version:
        notes.append("The reports were written by different tool versions; rule wording may differ.")
    for category, side, n in comparison.not_compared:
        when = "earlier" if side == "base" else "later"
        notes.append(f"'{category}' was scanned only in the {when} report; {n} finding(s) not compared.")
    if any(e.locations_truncated for e in comparison.entries):
        notes.append("Some location lists were truncated in a report; differences beyond them are not visible.")
    header += '<div class="note">' + "".join(f"<p>{_t(n)}</p>" for n in notes) + "</div>\n"

    entries = comparison.entries
    statuses = Counter(_status_now(e) for e in entries)
    main = _controls(
        _filter("class", "Change", [(k.value, title, counts[k.value]) for k, title, _ in _CLASS_GROUPS])
        + _filter(
            "status",
            "Status in the later scan",
            [
                *((s.value, s.value, statuses[s.value]) for s in _STATUS_ORDER),
                (NOT_IN_REPORT, "Not reported", statuses[NOT_IN_REPORT]),
            ],
        )
        + _filter("severity", "Severity", _severity_options(e.shown.severity for e in entries))
    )
    for kind, title, description in _CLASS_GROUPS:
        main += _group(title, description, [_entry(e, by_id) for e in entries if e.classification is kind])
    if not entries:
        main += "<p>There are no findings to compare.</p>\n"
    footer = f'<p class="note">{_t(DISCLAIMER)}</p>\n{_PRIVACY_NOTE}'
    return _page("WordPress security audit comparison", header, main, footer)


def _describe(snapshot: Snapshot) -> str:
    return (
        f"<code>{_t(snapshot.name)}</code>: WordPress {_t(snapshot.wordpress_version or 'unknown version')}, "
        f"wp-security-doctor {_t(snapshot.tool_version)}, checks {_t(', '.join(snapshot.checks))}"
    )


def _status_now(e: Entry) -> str:
    return NOT_IN_REPORT if e.head is None else e.head.status.value


def _state(f: Finding | None) -> str:
    if f is None:
        return "not reported"
    return f"{_tag(f.status.value)} {f.severity.value}, basis {f.basis.value}"


def _entry(e: Entry, rules: dict[str, Rule]) -> str:
    f, kind = e.shown, e.classification
    is_open = e.head is not None and e.head.status in OPEN
    body = _row("Earlier", _state(e.base)) + _row("Later", _state(e.head))
    if kind is Classification.CHANGED:
        body += _row("Added locations", _codes(e.locations_added))
        body += _row("Removed locations", _codes(e.locations_removed))
    elif kind is Classification.RESOLVED:
        body += _row("Earlier location", _codes(f.locations))
    else:
        body += _row("Location", _codes(f.locations))
    rule = rules.get(f.rule_id)
    if rule is not None and is_open:
        body += _row("Why it matters", _t(rule.explanation))
        body += _row("How to fix", _t(rule.remediation))
        body += _row("Documentation", _list(_link(x) for x in rule.references))
    worse = " (worse than before)" if e.worsened and kind is Classification.CHANGED else ""
    return (
        f'<article class="finding edge-{kind.value}" data-class="{kind.value}" data-status="{_status_now(e)}" '
        f'data-severity="{f.severity.value}">\n'
        f'<div>{_tag(kind.value)} {f.severity.value}{worse}<code class="rule">{_t(f.rule_id)}</code></div>\n'
        f"<h3>{_t(f.title)}</h3>\n<dl>\n{body}</dl>\n</article>\n"
    )
