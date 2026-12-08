"""Worker pool + global log bus for the Qt front-end.

Every mutating action runs on a QThreadPool worker. CLI invocations swap
sys.stdout/sys.stderr for a writer that forwards lines onto the log bus, so
the Process Log tab sees exactly what the CLI prints -- the GUI cannot drift
from the CLI output.
"""

from __future__ import annotations

import sys
import threading
import traceback

from PyQt6.QtCore import QObject, QRunnable, QThreadPool, pyqtSignal


class LogBus(QObject):
    """Global signal hub: log lines, busy state and status-bar text."""

    message = pyqtSignal(str, str)  # level ("plain"/"info"/"error"/...), text
    busy = pyqtSignal(bool)
    status = pyqtSignal(str)
    job_done = pyqtSignal(str, int)  # label, exit code


bus = LogBus()


class _BusWriter:
    """File-like object forwarding writes onto the log bus."""

    def __init__(self, level: str = "plain") -> None:
        self._level = level

    def write(self, text: str) -> int:
        if text:
            for line in text.rstrip("\n").splitlines() or [""]:
                bus.message.emit(self._level, line)
        return len(text)

    def flush(self) -> None:
        return None

    def isatty(self) -> bool:
        return False

    def fileno(self) -> int:
        raise OSError("no file descriptor")


class _Signals(QObject):
    finished = pyqtSignal(object, object)  # result, exception


# CLI jobs call cli.main(), which prints through sys.stdout/sys.stderr.  A
# global redirect is only safe while one CLI job owns it; the pool allows two
# threads, so serialise the redirect+call region on this lock.  Non-CLI tasks
# (searches, beautify) never swap the streams and are unaffected.
_stdout_lock = threading.RLock()


class _Task(QRunnable):
    def __init__(self, function, signals: _Signals, *, redirects_output: bool = True) -> None:
        super().__init__()
        self._function = function
        self._signals = signals
        self._redirects_output = redirects_output

    def run(self) -> None:  # pragma: no cover - thread body
        result: object = None
        error: BaseException | None = None
        if self._redirects_output:
            with _stdout_lock:
                old_out, old_err = sys.stdout, sys.stderr
                sys.stdout = _BusWriter()
                sys.stderr = _BusWriter("error")
                try:
                    result = self._function()
                except BaseException as exc:  # noqa: BLE001 - worker must not die silently
                    error = exc
                finally:
                    sys.stdout, sys.stderr = old_out, old_err
        else:
            try:
                result = self._function()
            except BaseException as exc:  # noqa: BLE001
                error = exc
        self._signals.finished.emit(result, error)


_pool = QThreadPool()
_pool.setMaxThreadCount(2)
_active = 0
_lock = threading.Lock()


def shutdown_workers() -> None:
    """Drain the pool on application exit."""
    _pool.clear()
    _pool.waitForDone(5000)


def run_task(label: str, function, on_result=None, *, redirects_output: bool = True) -> None:
    """Run function() on a worker thread; results come back on the main thread.

    ``redirects_output=False`` for pure compute jobs (searches, formatting)
    so they do not contend for the global stdout redirect used by CLI jobs.
    """
    global _active

    signals = _Signals()

    def _done(result: object, error: BaseException | None) -> None:
        global _active
        with _lock:
            _active -= 1
            if _active <= 0:
                bus.busy.emit(False)
        code = 0
        if error is not None:
            code = 1
            bus.message.emit("error", f"{label}: {error}")
            for line in traceback.format_exception(
                type(error), error, error.__traceback__
            ):
                bus.message.emit("error", line.rstrip("\n"))
        if on_result is not None and error is None:
            try:
                on_result(result)
            except BaseException as exc:  # noqa: BLE001
                bus.message.emit("error", f"{label}: {exc}")
                code = 1
        bus.status.emit(f"{label}: {'failed' if code else 'done'}")
        bus.job_done.emit(label, code)

    signals.finished.connect(_done)
    with _lock:
        _active += 1
        bus.busy.emit(True)
    _pool.start(_Task(function, signals, redirects_output=redirects_output))


class CLIExitError(Exception):
    """Raised when cli.main returns a nonzero exit code on a worker."""

    def __init__(self, code: int) -> None:
        super().__init__(f"exit code {code}")
        self.code = code


def run_cli(argv: list[str], label: str, on_done=None) -> None:
    """Run cli.main(argv) on a worker thread.

    job_done reports 0 only when the CLI exited 0; any nonzero exit becomes
    a CLIExitError so busy/failed state and the Process Log stay honest.
    """
    from . import cli

    def job() -> int:
        code = cli.main(list(argv))
        if code:
            raise CLIExitError(code)
        return code

    run_task(label, job, on_result=on_done)
