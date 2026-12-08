"""Run report: JSON artifact plus human-readable summary."""

from __future__ import annotations

import json
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from pathlib import Path

from . import __version__
from .util import human_size, sha256_file


def _now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


@dataclass
class Step:
    name: str
    status: str = "ok"
    duration_s: float = 0.0
    detail: str = ""


@dataclass
class Artifact:
    path: str
    sha256: str
    size: int


@dataclass
class RunReport:
    inputs: dict
    config: dict
    tool_version: str = __version__
    schema: str = "apkforge.run.v1"
    started_at: str = field(default_factory=_now)
    finished_at: str | None = None
    success: bool = False
    error: str | None = None
    steps: list[Step] = field(default_factory=list)
    artifacts: list[Artifact] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)

    def add_step(
        self,
        name: str,
        duration_s: float = 0.0,
        detail: str = "",
        status: str = "ok",
    ) -> None:
        self.steps.append(Step(name, status, round(duration_s, 3), detail))

    def add_artifact(self, path: str | Path) -> None:
        path = Path(path)
        if path.is_file():
            self.artifacts.append(
                Artifact(str(path), sha256_file(path), path.stat().st_size)
            )

    def finish(self, success: bool, error: str | None = None) -> None:
        self.success = success
        self.error = error
        self.finished_at = _now()

    def to_dict(self) -> dict:
        return asdict(self)

    def write(self, path: str | Path) -> Path:
        path = Path(path)
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps(self.to_dict(), indent=2) + "\n", encoding="utf-8")
        return path


def print_summary(report: RunReport) -> None:
    print()
    print("apkforge run summary")
    print("--------------------")
    for step in report.steps:
        detail = f"  {step.detail}" if step.detail else ""
        print(f"  [{step.status}] {step.name} ({step.duration_s:.2f}s){detail}")

    if report.artifacts:
        print("\nartifacts:")
        for artifact in report.artifacts:
            print(
                f"  {artifact.path}  {human_size(artifact.size)}  "
                f"sha256={artifact.sha256}"
            )

    for warning in report.warnings:
        print(f"  warning: {warning}")

    print(f"\nresult: {'SUCCESS' if report.success else 'FAILED'}")
