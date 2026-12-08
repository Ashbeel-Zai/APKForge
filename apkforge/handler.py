"""Metasploit multi/handler resource script generation."""

from __future__ import annotations

import subprocess
from pathlib import Path

from .errors import DependencyError
from .util import step, which

RC_TEMPLATE = """use exploit/multi/handler
set PAYLOAD {payload}
set LHOST {lhost}
set LPORT {lport}
set ExitOnSession false
exploit -j -z
"""


def build_rc(lhost: str, lport: int, payload: str) -> str:
    return RC_TEMPLATE.format(payload=payload, lhost=lhost, lport=lport)


def write_rc(path: str | Path, lhost: str, lport: int, payload: str) -> Path:
    path = Path(path).expanduser()
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(build_rc(lhost, lport, payload), encoding="utf-8")
    return path


def launch(rc_path: str | Path) -> int:
    if which("msfconsole") is None:
        raise DependencyError(
            "msfconsole not found", hint="install Metasploit Framework"
        )
    step(f"starting msfconsole -r {rc_path}")
    return subprocess.call(["msfconsole", "-r", str(rc_path)])
