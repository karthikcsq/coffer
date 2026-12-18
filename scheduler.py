"""Per-user schedule for `coffer codex-once`: systemd user timer or macOS LaunchAgent.

No sudo. Units live under the user's own config directories. The PATH and the
codex path seen at install time are written into the unit, since timers and
LaunchAgents start with a minimal environment.
"""

from __future__ import annotations

import contextlib
import os
import plistlib
import subprocess
import sys
from pathlib import Path

__all__ = [
    "install",
    "uninstall",
    "unit_paths",
    "install_worker",
    "uninstall_worker",
    "worker_unit_paths",
    "INTERVAL",
]

INTERVAL = 120  # seconds
NAME = "coffer-codex"
LABEL = "com.coffer.codex"
WORKER_NAME = "coffer-worker"
WORKER_LABEL = "com.coffer.worker"


def _platform(plat: str | None) -> str:
    plat = plat or sys.platform
    if plat.startswith("linux"):
        return "linux"
    if plat == "darwin":
        return "darwin"
    raise RuntimeError(f"No scheduler support for {plat}.")


def unit_paths(plat: str | None = None) -> list[Path]:
    if _platform(plat) == "linux":
        base = os.environ.get("XDG_CONFIG_HOME") or str(Path.home() / ".config")
        d = Path(base) / "systemd" / "user"
        return [d / f"{NAME}.service", d / f"{NAME}.timer"]
    return [Path.home() / "Library" / "LaunchAgents" / f"{LABEL}.plist"]


def _systemd_quote(arg: str) -> str:
    if any(c in arg for c in "\n\r\0"):
        raise ValueError("argument contains a control character")
    arg = arg.replace("\\", "\\\\").replace('"', '\\"')
    return '"' + arg.replace("%", "%%").replace("$", "$$") + '"'


def _run(cmd: list[str]) -> subprocess.CompletedProcess:
    return subprocess.run(
        cmd, stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=30
    )


def install(argv: list[str], env: dict[str, str], plat: str | None = None) -> str:
    """Write and start the schedule. argv runs one reading; env is added to it."""
    plat = _platform(plat)
    paths = unit_paths(plat)
    paths[0].parent.mkdir(parents=True, exist_ok=True)
    if plat == "linux":
        envlines = "".join(
            f"Environment={_systemd_quote(f'{k}={v}')}\n"
            for k, v in sorted(env.items())
        )
        paths[0].write_text(
            "[Unit]\nDescription=Coffer Codex quota reading\n\n[Service]\n"
            "Type=oneshot\n"
            f"{envlines}"
            f"ExecStart={' '.join(_systemd_quote(a) for a in argv)}\n"
            "TimeoutStartSec=60\nStandardOutput=null\n"
        )
        paths[1].write_text(
            "[Unit]\nDescription=Coffer Codex quota reading every 2 minutes\n\n[Timer]\n"
            f"OnBootSec=60\nOnUnitActiveSec={INTERVAL}\nAccuracySec=15\n\n"
            "[Install]\nWantedBy=timers.target\n"
        )
        for cmd in (
            ["systemctl", "--user", "daemon-reload"],
            ["systemctl", "--user", "enable", "--now", f"{NAME}.timer"],
        ):
            r = _run(cmd)
            if r.returncode != 0:
                raise RuntimeError(f"{' '.join(cmd)} failed (exit {r.returncode}).")
        return f"Installed systemd user timer {NAME}.timer ({paths[1]})."
    with open(paths[0], "wb") as f:
        plistlib.dump(
            {
                "Label": LABEL,
                "ProgramArguments": list(argv),
                "EnvironmentVariables": dict(env),
                "StartInterval": INTERVAL,
                "RunAtLoad": True,
                "ProcessType": "Background",
                "StandardOutPath": "/dev/null",
                "StandardErrorPath": "/dev/null",
            },
            f,
        )
    domain = f"gui/{os.getuid()}"
    _run(["launchctl", "bootout", f"{domain}/{LABEL}"])  # replace an older copy
    r = _run(["launchctl", "bootstrap", domain, str(paths[0])])
    if r.returncode != 0:
        raise RuntimeError(f"launchctl bootstrap failed (exit {r.returncode}).")
    return f"Installed LaunchAgent {LABEL} ({paths[0]})."


def uninstall(plat: str | None = None) -> bool:
    """Stop and remove the schedule. Returns True if anything was removed."""
    try:
        plat = _platform(plat)
    except RuntimeError:
        return False
    paths = unit_paths(plat)
    present = any(p.exists() for p in paths)
    if not present:
        return False
    try:
        if plat == "linux":
            _run(["systemctl", "--user", "disable", "--now", f"{NAME}.timer"])
        else:
            _run(["launchctl", "bootout", f"gui/{os.getuid()}/{LABEL}"])
    except (OSError, subprocess.TimeoutExpired):
        pass  # files are still removed so the schedule cannot come back
    for p in paths:
        p.unlink(missing_ok=True)
    if plat == "linux":
        with contextlib.suppress(OSError, subprocess.TimeoutExpired):
            _run(["systemctl", "--user", "daemon-reload"])
    return True


def worker_unit_paths(plat: str | None = None) -> list[Path]:
    if _platform(plat) == "linux":
        base = os.environ.get("XDG_CONFIG_HOME") or str(Path.home() / ".config")
        return [Path(base) / "systemd" / "user" / f"{WORKER_NAME}.service"]
    return [Path.home() / "Library" / "LaunchAgents" / f"{WORKER_LABEL}.plist"]


def install_worker(
    argv: list[str], env: dict[str, str], plat: str | None = None
) -> str:
    """Write and start the background pool worker service."""
    plat = _platform(plat)
    paths = worker_unit_paths(plat)
    paths[0].parent.mkdir(parents=True, exist_ok=True)
    if plat == "linux":
        envlines = "".join(
            f"Environment={_systemd_quote(f'{k}={v}')}\n"
            for k, v in sorted(env.items())
        )
        paths[0].write_text(
            "[Unit]\nDescription=Coffer pool execution worker\n"
            "After=network-online.target\n\n[Service]\n"
            "Type=simple\n"
            f"{envlines}"
            f"ExecStart={' '.join(_systemd_quote(a) for a in argv)}\n"
            "Restart=always\nRestartSec=5\n\n"
            "[Install]\nWantedBy=default.target\n"
        )
        for cmd in (
            ["systemctl", "--user", "daemon-reload"],
            ["systemctl", "--user", "enable", "--now", f"{WORKER_NAME}.service"],
        ):
            r = _run(cmd)
            if r.returncode != 0:
                raise RuntimeError(f"{' '.join(cmd)} failed (exit {r.returncode}).")
        return f"Installed systemd user service {WORKER_NAME}.service ({paths[0]})."
    with open(paths[0], "wb") as f:
        plistlib.dump(
            {
                "Label": WORKER_LABEL,
                "ProgramArguments": list(argv),
                "EnvironmentVariables": dict(env),
                "RunAtLoad": True,
                "KeepAlive": True,
                "ProcessType": "Background",
                "StandardOutPath": "/dev/null",
                "StandardErrorPath": "/dev/null",
            },
            f,
        )
    domain = f"gui/{os.getuid()}"
    _run(["launchctl", "bootout", f"{domain}/{WORKER_LABEL}"])
    r = _run(["launchctl", "bootstrap", domain, str(paths[0])])
    if r.returncode != 0:
        raise RuntimeError(f"launchctl bootstrap failed (exit {r.returncode}).")
    return f"Installed LaunchAgent {WORKER_LABEL} ({paths[0]})."


def uninstall_worker(plat: str | None = None) -> bool:
    """Stop and remove the background worker service."""
    try:
        plat = _platform(plat)
    except RuntimeError:
        return False
    paths = worker_unit_paths(plat)
    if not any(p.exists() for p in paths):
        return False
    try:
        if plat == "linux":
            _run(["systemctl", "--user", "disable", "--now", f"{WORKER_NAME}.service"])
        else:
            _run(["launchctl", "bootout", f"gui/{os.getuid()}/{WORKER_LABEL}"])
    except (OSError, subprocess.TimeoutExpired):
        pass
    for p in paths:
        p.unlink(missing_ok=True)
    if plat == "linux":
        with contextlib.suppress(OSError, subprocess.TimeoutExpired):
            _run(["systemctl", "--user", "daemon-reload"])
    return True
