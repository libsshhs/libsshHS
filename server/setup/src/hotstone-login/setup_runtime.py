"""Process logging and controlled cancellation for the installer.

Command stdin is deliberately never logged: it can contain passwords or key data.
The original per-user server and systemd helpers remain independent of the UI.
"""
from contextlib import contextmanager
from datetime import datetime, timezone
import os
from pathlib import Path
import shlex
import signal
import subprocess
import threading
import termios
import time

from setup_i18n import tr


class Cancelled(RuntimeError):
    pass


_execution = None


def active():
    return _execution


def set_execution(value):
    global _execution
    _execution = value


class Execution:
    def __init__(self, ui=None, log_path=None):
        self.ui = ui
        self.log_path = Path(log_path) if log_path else None
        self._stream = None
        self._lock = threading.RLock()
        self._chunks = []
        self.cancel_pending = False
        self.recovering = False
        self.log_error = None
        self.terminal_lost = False
        self.phase = ""
        if self.log_path:
            self.log_path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
            fd = os.open(self.log_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
            self._stream = os.fdopen(fd, "w", encoding="utf-8")
        self.log("HotStone installer preview 11 | " + datetime.now(timezone.utc).isoformat())

    def log(self, text):
        # Terminal control characters from subprocess output are not interpreted.
        text = str(text).replace("\x1b", "[ESC]").replace("\x00", "[NUL]")
        with self._lock:
            self._chunks.append(text)
            if self._stream:
                try:
                    self._stream.write(text + ("" if text.endswith("\n") else "\n"))
                    self._stream.flush()
                except (OSError, UnicodeError) as error:
                    # Losing a diagnostic destination must not interrupt dpkg,
                    # stop pipe drainage or prevent restoration of access.
                    self.log_error = str(error)
                    self._chunks.append("[log destination failed; continuing safely] " + str(error))
                    stream, self._stream = self._stream, None
                    try:
                        stream.close()
                    except (OSError, UnicodeError):
                        pass

    def lose_terminal(self):
        self.terminal_lost = True
        self.ui = None
        self.log("[terminal disconnected; transaction/recovery continues without terminal output]")

    def text(self):
        with self._lock:
            return "\n".join(self._chunks)

    def poll(self, cancellable=False):
        if not self.ui or self.recovering:
            return
        try:
            action = self.ui.poll_action()
            if action == "help":
                self.ui.log_view(self.text(), tr("Prüfprotokoll", "Test log"))
        except (OSError, EOFError, UnicodeError, termios.error):
            self.lose_terminal()
            return
        if action == "cancel":
            self.cancel_pending = True
            self.log(tr("Abbruch angefordert; laufende Änderungen werden kontrolliert beendet.",
                        "Cancellation requested; current changes will be completed safely."))

    def checkpoint(self):
        self.poll()
        if self.cancel_pending and not self.recovering:
            raise Cancelled(tr("Einrichtung abgebrochen.", "Setup cancelled."))

    @contextmanager
    def recovery(self):
        before = self.recovering
        self.recovering = True
        try:
            yield
        finally:
            self.recovering = before

    def close(self):
        if self._stream:
            stream, self._stream = self._stream, None
            try:
                stream.flush()
                os.fsync(stream.fileno())
                stream.close()
            except (OSError, UnicodeError) as error:
                self.log_error = str(error)
                try:
                    stream.close()
                except (OSError, UnicodeError):
                    pass


def run(args, *, check=False, text=False, capture_output=False, input=None,
        timeout=None, cancellable=False, **kwargs):
    """subprocess.run-compatible subset; never interrupt package writes halfway.

When a UI is active, separate reader threads drain both pipes while a log viewer
is open. Read-only probes may be terminated; package/systemd changes wait until
the command finishes before the outer transaction receives cancellation.
"""
    execution = active()
    if execution is None:
        return subprocess.run(args, check=check, text=text, capture_output=capture_output,
                              input=input, timeout=timeout, **kwargs)
    execution.log("$ " + shlex.join(str(a) for a in args))
    kwargs.pop("stdout", None)
    kwargs.pop("stderr", None)
    kwargs.pop("encoding", None)
    kwargs.pop("errors", None)
    data = input.encode("utf-8") if isinstance(input, str) else input
    if data is not None:
        kwargs.pop("stdin", None)
    started = time.monotonic()
    process = subprocess.Popen(args, stdin=subprocess.PIPE if data is not None else kwargs.pop("stdin", None),
                               stdout=subprocess.PIPE, stderr=subprocess.PIPE, **kwargs)
    stdout, stderr = bytearray(), bytearray()

    def consume(stream, target):
        try:
            while True:
                chunk = stream.read1(8192)
                if not chunk:
                    break
                target.extend(chunk)
                execution.log(chunk.decode("utf-8", errors="replace"))
        finally:
            stream.close()

    readers = [threading.Thread(target=consume, args=(process.stdout, stdout), daemon=True),
               threading.Thread(target=consume, args=(process.stderr, stderr), daemon=True)]
    for reader in readers:
        reader.start()
    def supply():
        try:
            process.stdin.write(data)
        except (BrokenPipeError, OSError):
            pass
        finally:
            try:
                process.stdin.close()
            except (BrokenPipeError, OSError):
                pass
    writer = None
    if data is not None:
        writer = threading.Thread(target=supply, daemon=True)
        writer.start()
    timed_out = False
    cancelled = False
    try:
        while process.poll() is None:
            execution.poll(cancellable)
            if cancellable and execution.cancel_pending and not execution.recovering:
                cancelled = True
                process.terminate()
                break
            if timeout is not None and time.monotonic() - started > timeout:
                timed_out = True
                process.kill()
                break
            time.sleep(0.05)
        process.wait(timeout=10)
    except BaseException:
        if process.poll() is None:
            process.kill()
        process.wait()
        raise
    finally:
        for reader in readers:
            reader.join(timeout=10)
        if writer:
            writer.join(timeout=10)
    out, err = bytes(stdout), bytes(stderr)
    if text:
        out, err = out.decode("utf-8", errors="replace"), err.decode("utf-8", errors="replace")
    execution.log(f"[exit {process.returncode}]")
    if timed_out:
        raise subprocess.TimeoutExpired(args, timeout, output=out, stderr=err)
    if cancelled:
        raise Cancelled(tr("Prüfung abgebrochen.", "Check cancelled."))
    if check and process.returncode:
        raise subprocess.CalledProcessError(process.returncode, args, output=out, stderr=err)
    if execution.cancel_pending and not execution.recovering:
        raise Cancelled(tr("Abbruch am sicheren Haltepunkt.", "Cancelled at a safe stopping point."))
    result = subprocess.CompletedProcess(args, process.returncode, out, err)
    return result
