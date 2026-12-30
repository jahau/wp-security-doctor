"""File names that are not valid UTF-8.

Python stands in for each byte it cannot decode with a lone surrogate, which cannot be
encoded again when a report is written. Reports show the byte as ``\\xNN`` instead.
"""

from __future__ import annotations

import json
import re

_SURROGATE_RE = re.compile("[\ud800-\udfff]")


def _visible(match: re.Match[str]) -> str:
    code = ord(match.group())
    # U+DC80 to U+DCFF stand for the bytes 80 to FF. Windows names can contain any other surrogate.
    return f"\\x{code - 0xDC00:02x}" if 0xDC80 <= code <= 0xDCFF else f"\\u{code:04x}"


def escape_undecodable(text: str) -> str:
    """Make undecodable bytes visible, so that the text can be written as UTF-8."""
    return _SURROGATE_RE.sub(_visible, text)


def dump_json(document: object) -> str:
    """Serialise a report. The backslash of an escaped byte is itself escaped for JSON."""
    text = json.dumps(document, indent=2, ensure_ascii=False)
    return _SURROGATE_RE.sub(lambda m: "\\" + _visible(m), text) + "\n"


def path_bytes(path: str) -> bytes:
    """The bytes of a path as they are on disk."""
    try:
        return path.encode("utf-8", "surrogateescape")
    except UnicodeEncodeError:
        return path.encode("utf-8", "surrogatepass")
