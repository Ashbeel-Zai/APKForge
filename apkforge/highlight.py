"""Syntax highlighting for the Workshop file editor.

Supports the four languages an APK workflow actually touches: ``smali``,
``json``, ``xml`` and ``java``. Language is picked automatically from the
file extension; unknown extensions leave the document unstyled.

The highlighter is deliberately dependency-free (only Qt) so the GUI keeps
working when optional tooling is absent.
"""

from __future__ import annotations

import re
from pathlib import Path

from PyQt6.QtGui import QColor, QSyntaxHighlighter, QTextCharFormat, QTextDocument

# Extension -> language name.  AndroidManifest.xml and resources both land
# here, as do the JSON reports apkforge writes.
LANGUAGE_BY_SUFFIX: dict[str, str] = {
    ".smali": "smali",
    ".json": "json",
    ".xml": "xml",
    ".java": "java",
}

SUPPORTED_LANGUAGES = ("smali", "json", "xml", "java", "text")

# Colours chosen to stay readable on the pure-black editor background.
_COLORS: dict[str, str] = {
    "keyword": "#c586c0",
    "instruction": "#569cd6",
    "string": "#ce9178",
    "number": "#b5cea8",
    "comment": "#7cae6a",
    "type": "#4ec9b0",
    "register": "#9cdcfe",
    "tag": "#569cd6",
    "attribute": "#9cdcfe",
    "key": "#9cdcfe",
    "literal": "#c586c0",
    "annotation": "#dcdcaa",
}

# (pattern, role) rules applied per line.  Block-comment state is handled
# separately in highlightBlock().
_RULES: dict[str, list[tuple[re.Pattern[str], str]]] = {
    "smali": [
        (re.compile(r"^\s*#.*$"), "comment"),
        (re.compile(r'"(?:[^"\\]|\\.)*"'), "string"),
        (re.compile(r"\bL[\w/$]+;"), "type"),
        (re.compile(r"\bv\d+\b"), "register"),
        (
            re.compile(
                r"\b(?:class|public|private|protected|static|final|abstract|"
                r"interface|enum|super|extends|implements|direct|virtual|"
                r"constructor|synchronized|native|transient|volatile|"
                r"annotation|system|readonly|synthetic)\b"
            ),
            "keyword",
        ),
        (
            re.compile(
                r"\b(?:invoke-[-\w]+|const(?:/[\w]+)?|move(?:/[\w]+)?|"
                r"iget(?:/[\w]+)?|iput(?:/[\w]+)?|sget(?:/[\w]+)?|"
                r"sput(?:/[\w]+)?|if-[-\w]+|goto(?:/[\w]+)?|return|"
                r"check-cast|instance-of|new-instance|new-array|"
                r"fill-array-data|filled-new-array|throw|monitor-[-\w]+|"
                r"array-[-\w]+|[anx]eg-|not-|add-|sub-|mul-|div-|rem-|"
                r"and-|or-|xor-|shl-|shr-|ushr-)\b"
            ),
            "instruction",
        ),
        (re.compile(r"\b0x[0-9a-fA-F]+\b|\b-?\d+[LlFf]?\b"), "number"),
    ],
    "json": [
        (re.compile(r'"(?:[^"\\]|\\.)*"(?=\s*:)'), "key"),
        (re.compile(r'"(?:[^"\\]|\\.)*"'), "string"),
        (re.compile(r"\b-?\d+(?:\.\d+)?(?:[eE][+-]?\d+)?\b"), "number"),
        (re.compile(r"\b(?:true|false|null)\b"), "literal"),
    ],
    "xml": [
        (re.compile(r"<!--.*?-->"), "comment"),
        (re.compile(r"</?[\w.:-]+"), "tag"),
        (re.compile(r"\b[\w:.-]+(?==)"), "attribute"),
        (re.compile(r'"[^"\n]*"|\'[^\'\n]*\''), "string"),
    ],
    "java": [
        (re.compile(r"//.*$"), "comment"),
        (re.compile(r"@\w+"), "annotation"),
        (re.compile(r'"(?:[^"\\]|\\.)*"'), "string"),
        (re.compile(r"'(?:[^'\\]|\\.)*'"), "string"),
        (
            re.compile(
                r"\b(?:public|private|protected|class|interface|extends|"
                r"implements|static|final|void|int|long|short|byte|char|"
                r"float|double|boolean|return|if|else|for|while|do|switch|"
                r"case|break|continue|new|import|package|try|catch|finally|"
                r"throw|throws|super|this|null|true|false|instanceof|"
                r"synchronized|volatile|native|abstract|enum)\b"
            ),
            "keyword",
        ),
        (re.compile(r"\b0x[\da-fA-F]+[Ll]?\b|\b-?\d+(?:\.\d+)?[fFdDlL]?\b"), "number"),
    ],
}

# Block comment delimiters; state 1 means "inside a block comment".
_BLOCK: dict[str, tuple[str, str]] = {
    "java": (r"/\*", r"\*/"),
    "xml": (r"<!--", r"-->"),
}


def language_for(path: Path | str) -> str:
    """Return the language name for a path, or ``"text"`` when unsupported."""
    suffix = Path(path).suffix.lower()
    return LANGUAGE_BY_SUFFIX.get(suffix, "text")


class CodeHighlighter(QSyntaxHighlighter):
    """A QSyntaxHighlighter that can switch language in place."""

    def __init__(self, document: QTextDocument, language: str = "text") -> None:
        super().__init__(document)
        self._language = "text"
        self._formats: dict[str, QTextCharFormat] = {}
        self._build_formats()
        self.set_language(language)

    def _build_formats(self) -> None:
        for role, color in _COLORS.items():
            fmt = QTextCharFormat()
            fmt.setForeground(QColor(color))
            if role in ("keyword", "instruction", "tag", "literal"):
                fmt.setFontWeight(600)
            self._formats[role] = fmt
        self._blank = QTextCharFormat()

    def language(self) -> str:
        return self._language

    def set_language(self, language: str) -> None:
        """Switch highlighting language; ``text`` disables all rules."""
        if language not in SUPPORTED_LANGUAGES:
            language = "text"
        if language == self._language:
            return
        self._language = language
        self.setCurrentBlockState(0)
        self.rehighlight()

    # ------------------------------------------------------------ Qt hook
    def highlightBlock(self, text: str) -> None:  # noqa: N802
        language = self._language
        if language == "text":
            return

        rules = _RULES.get(language, ())
        # Apply ordinary rules first.  Later block-comment formatting
        # overrides anything painted underneath it.
        for pattern, role in rules:
            for match in pattern.finditer(text):
                self.setFormat(match.start(), match.end() - match.start(), self._formats[role])

        delimiters = _BLOCK.get(language)
        if not delimiters:
            return
        start_re, end_re = delimiters
        state = self.previousBlockState()
        search_from = 0

        if state == 1:
            end = re.search(end_re, text)
            if end:
                self.setFormat(0, end.end(), self._formats["comment"])
                search_from = end.end()
            else:
                self.setFormat(0, len(text), self._formats["comment"])
                self.setCurrentBlockState(1)
                return

        start = re.search(start_re, text[search_from:])
        if start:
            begin = search_from + start.start()
            after = search_from + start.end()
            end = re.search(end_re, text[after:])
            if end:
                self.setFormat(begin, after + end.end() - begin, self._formats["comment"])
            else:
                self.setFormat(begin, len(text) - begin, self._formats["comment"])
                self.setCurrentBlockState(1)
