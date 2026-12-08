"""Pure text helpers for the Workshop editor.

Reformatting is shared by the PyQt6 editor and the test suite. It has no UI
toolkit dependency — the UI lives entirely in ``simple_app.py`` /
``designed_app.py``.
"""

from __future__ import annotations

import json
import re
from pathlib import Path
from xml.dom import minidom

_MAX_TEXT_BYTES = 8 * 1024 * 1024


def _looks_binary(path: Path) -> bool:
    try:
        with path.open("rb") as handle:
            return b"\x00" in handle.read(8192)
    except OSError:
        return True


def beautify(text: str, path: Path) -> str:
    """Reformat content by file type. Raises ValueError on malformed input."""
    suffix = path.suffix.lower()
    if suffix == ".xml":
        try:
            dom = minidom.parseString(text)
        except Exception as exc:  # expat error surface as ValueError
            raise ValueError(str(exc)) from exc
        pretty = dom.toprettyxml(indent="  ")
        return "\n".join(line for line in pretty.splitlines() if line.strip())
    if suffix == ".smali":
        return _beautify_smali(text)
    if suffix == ".json":
        return json.dumps(json.loads(text), indent=2, ensure_ascii=False) + "\n"
    return "\n".join(line.rstrip() for line in text.splitlines()) + "\n"


def _beautify_smali(text: str) -> str:
    """Normalise smali layout: method headers and out-of-method directives at
    column 0, everything inside a method at one indent level."""
    out: list[str] = []
    in_method = False
    for raw in text.splitlines():
        line = raw.rstrip()
        stripped = line.strip()
        if not stripped:
            if out and out[-1] == "":
                continue
            out.append("")
            continue
        if stripped.startswith(".method"):
            in_method = True
            out.append(stripped)
        elif stripped.startswith(".end method"):
            in_method = False
            out.append(stripped)
        elif in_method:
            out.append("    " + stripped)
        else:
            out.append(stripped)
    return "\n".join(out) + "\n"
