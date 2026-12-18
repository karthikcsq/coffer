"""Read Codex rate limits through the signed-in user's own Codex CLI.

Runs `codex app-server --listen stdio://` and speaks its documented JSON-RPC over
stdio: initialize, the initialized notification, then account/rateLimits/read.
No thread is started, so no prompt is sent and no session is recorded. This
module never opens Codex credential or session files; the CLI does its own auth.

read_rate_limits() returns a JSON string {"result": ...} that usage.parse_usage
accepts. Errors are CodexError with a short message and never include the
CLI's raw output.
"""

from __future__ import annotations

import contextlib
import json
import os
import selectors
import shutil
import signal
import subprocess
import time

__all__ = ["CodexError", "find_codex", "read_rate_limits"]

TIMEOUT = 25.0  # seconds for the whole exchange
MAX_LINE = 1 << 20


class CodexError(Exception):
    pass


def find_codex() -> str:
    """Absolute path of the codex executable from AI_POOL_CODEX or PATH."""
    explicit = os.environ.get("AI_POOL_CODEX")
    if explicit:
        if os.path.isfile(explicit) and os.access(explicit, os.X_OK):
            return os.path.abspath(explicit)
        raise CodexError(f"AI_POOL_CODEX is not an executable file: {explicit}")
    found = shutil.which("codex")
    if not found:
        raise CodexError(
            "Codex CLI not found on PATH. Install it and run `codex login`."
        )
    return os.path.abspath(found)


def _send(proc, msg: dict) -> None:
    proc.stdin.write((json.dumps(msg) + "\n").encode())
    proc.stdin.flush()


def _wait_for(proc, sel, buf: bytearray, want_id: int, deadline: float) -> dict:
    while True:
        nl = buf.find(b"\n")
        while nl >= 0:
            line = bytes(buf[:nl])
            del buf[: nl + 1]
            try:
                msg = json.loads(line)
            except ValueError:
                msg = None
            if (
                isinstance(msg, dict)
                and msg.get("id") == want_id
                and "method" not in msg
            ):
                return msg
            nl = buf.find(b"\n")  # notifications and server requests are ignored
        if len(buf) > MAX_LINE:
            raise CodexError("Codex sent an oversized message.")
        left = deadline - time.monotonic()
        if left <= 0:
            raise CodexError("Codex did not answer in time.")
        if not sel.select(left):
            continue
        chunk = os.read(proc.stdout.fileno(), 65536)
        if not chunk:
            raise CodexError("Codex exited before answering.")
        buf += chunk


def _stop(proc) -> None:
    for closer in (proc.stdin, proc.stdout):
        with contextlib.suppress(OSError):
            closer.close()
    if proc.poll() is None:
        for sig, wait in ((signal.SIGTERM, 2), (signal.SIGKILL, 2)):
            try:
                os.killpg(proc.pid, sig)
            except (ProcessLookupError, PermissionError):
                break
            try:
                proc.wait(wait)
                break
            except subprocess.TimeoutExpired:
                continue
    # A subprocess may outlive its parent even after SIGTERM.
    with contextlib.suppress(ProcessLookupError, PermissionError):
        os.killpg(proc.pid, signal.SIGKILL)


def read_rate_limits(codex: str | None = None, timeout: float = TIMEOUT) -> str:
    exe = codex or find_codex()
    deadline = time.monotonic() + timeout
    try:
        proc = subprocess.Popen(
            [exe, "app-server", "--listen", "stdio://"],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            start_new_session=True,
            close_fds=True,
        )
    except OSError as e:
        raise CodexError(f"Could not start Codex CLI ({e.strerror}).") from None
    sel = selectors.DefaultSelector()
    try:
        sel.register(proc.stdout, selectors.EVENT_READ)
        buf = bytearray()
        _send(
            proc,
            {
                "method": "initialize",
                "id": 1,
                "params": {
                    "clientInfo": {
                        "name": "ai_pool",
                        "title": "AI Pool",
                        "version": "1",
                    }
                },
            },
        )
        init = _wait_for(proc, sel, buf, 1, deadline)
        if "error" in init:
            raise CodexError("Codex refused to initialize.")
        _send(proc, {"method": "initialized"})
        _send(proc, {"method": "account/rateLimits/read", "id": 2})
        resp = _wait_for(proc, sel, buf, 2, deadline)
        if "error" in resp:
            err = resp["error"]
            code = err.get("code") if isinstance(err, dict) else None
            raise CodexError(
                f"Codex could not read rate limits (code {code}). Is `codex login` done?"
            )
        if not isinstance(resp.get("result"), dict):
            raise CodexError("Codex returned no rate limits.")
        return json.dumps({"result": resp["result"]})
    except (BrokenPipeError, ConnectionResetError):
        raise CodexError("Codex exited before answering.") from None
    finally:
        sel.close()
        _stop(proc)
