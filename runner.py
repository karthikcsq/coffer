"""Execution, workspace snapshotting, and multi-profile pool management for Coffer.

Python 3.10+ standard library only. Handles:
- Packing/unpacking workspace files cleanly for remote worker execution
- Running Claude Code (`claude -p`) and Codex (`codex exec`) non-interactively
- Managing isolated local accounts (`CLAUDE_CONFIG_DIR` / `CODEX_HOME`) with
  protected weekly baselines, file locking, and session continuity
"""

from __future__ import annotations

import base64
import contextlib
import fcntl
import hashlib
import io
import json
import os
import shutil
import subprocess
import tarfile
import tempfile
import time
from pathlib import Path

from allocator import FULL, donor_headroom, pick_donor
from codex_probe import CodexError, find_codex, read_rate_limits
from usage import parse_usage

__all__ = [
    "ProfileStore",
    "RunnerError",
    "apply_patch",
    "capture_patch",
    "find_claude",
    "looks_rate_limited",
    "pack_workspace",
    "run_claude",
    "run_codex",
    "unpack_workspace",
]

MAX_BUNDLE_BYTES = 4 * 1024 * 1024
MAX_PATCH_BYTES = 1024 * 1024
SKIP_DIRS = {".git", "node_modules", "__pycache__", ".venv", "venv", ".coffer"}


class RunnerError(Exception):
    pass


def looks_rate_limited(res: dict) -> bool:
    if res.get("exit_code", 0) == 0:
        return False
    text = f"{res.get('stdout', '')}\n{res.get('stderr', '')}".lower()
    needles = (
        "rate limit",
        "usage limit",
        "hit your limit",
        "limit reached",
        "quota exceeded",
        "429",
    )
    return any(n in text for n in needles)


def find_claude() -> str:
    """Absolute path of the claude executable from COFFER_CLAUDE or PATH."""
    explicit = os.environ.get("COFFER_CLAUDE")
    if explicit:
        if os.path.isfile(explicit) and os.access(explicit, os.X_OK):
            return os.path.abspath(explicit)
        raise RunnerError(f"COFFER_CLAUDE is not an executable file: {explicit}")
    found = shutil.which("claude")
    if not found:
        raise RunnerError(
            "Claude Code CLI not found on PATH. Install it and run `claude auth login`."
        )
    return os.path.abspath(found)


def _git(cwd: Path, args: list[str], timeout: int = 30) -> subprocess.CompletedProcess:
    return subprocess.run(
        ["git", *args],
        cwd=str(cwd),
        stdin=subprocess.DEVNULL,
        capture_output=True,
        text=True,
        timeout=timeout,
    )


def _is_git_repo(cwd: Path) -> bool:
    try:
        r = _git(cwd, ["rev-parse", "--is-inside-work-tree"], timeout=5)
        return r.returncode == 0 and r.stdout.strip() == "true"
    except (OSError, subprocess.SubprocessError):
        return False


def _workspace_files(cwd: Path) -> list[Path]:
    if _is_git_repo(cwd):
        r = subprocess.run(
            ["git", "ls-files", "-z", "-co", "--exclude-standard"],
            cwd=str(cwd),
            stdin=subprocess.DEVNULL,
            capture_output=True,
            timeout=15,
        )
        if r.returncode == 0:
            files = []
            for raw in r.stdout.split(b"\0"):
                if not raw:
                    continue
                rel = Path(raw.decode("utf-8", errors="surrogateescape"))
                if any(part in SKIP_DIRS for part in rel.parts):
                    continue
                full = cwd / rel
                if full.is_file() and not full.is_symlink():
                    files.append(rel)
            return files
    files = []
    for root, dirs, names in os.walk(cwd):
        dirs[:] = [d for d in sorted(dirs) if d not in SKIP_DIRS]
        for name in sorted(names):
            full = Path(root) / name
            if full.is_file() and not full.is_symlink():
                files.append(full.relative_to(cwd))
    return files


def pack_workspace(cwd: Path, max_bytes: int = MAX_BUNDLE_BYTES) -> str:
    """Pack workspace files (excluding .git and ignored files) as base64 tar.gz."""
    cwd = cwd.resolve()
    files = _workspace_files(cwd)
    buf = io.BytesIO()
    total = 0
    with tarfile.open(fileobj=buf, mode="w:gz") as tf:
        for rel in files:
            full = cwd / rel
            try:
                st = full.stat()
            except OSError:
                continue
            total += st.st_size
            if total > max_bytes * 2:
                raise RunnerError(
                    f"Workspace exceeds size limit ({max_bytes // (1024 * 1024)} MiB). Use --no-repo."
                )
            tf.add(full, arcname=rel.as_posix(), recursive=False)
    raw = buf.getvalue()
    if len(raw) > max_bytes:
        raise RunnerError(
            f"Compressed workspace exceeds {max_bytes // (1024 * 1024)} MiB. Use --no-repo."
        )
    return base64.b64encode(raw).decode("ascii")


def unpack_workspace(bundle_b64: str, dest: Path) -> None:
    """Safely unpack regular files into dest and initialize a clean git baseline."""
    dest = dest.resolve()
    dest.mkdir(parents=True, exist_ok=True)
    raw = base64.b64decode(bundle_b64.encode("ascii"), validate=True)
    with tarfile.open(fileobj=io.BytesIO(raw), mode="r:gz") as tf:
        for member in tf.getmembers():
            if not member.isfile():
                continue  # ignore directories/symlinks/special files
            rel = Path(member.name)
            if (
                rel.is_absolute()
                or ".." in rel.parts
                or any("\x00" in p for p in rel.parts)
            ):
                raise RunnerError("Unsafe path in workspace bundle")
            target = (dest / rel).resolve()
            if dest not in target.parents and target != dest:
                raise RunnerError("Path escape in workspace bundle")
            target.parent.mkdir(parents=True, exist_ok=True)
            src_f = tf.extractfile(member)
            if src_f is None:
                continue
            with src_f, open(target, "wb") as out_f:
                shutil.copyfileobj(src_f, out_f)
            os.chmod(target, 0o755 if (member.mode & 0o111) else 0o644)
    _git(dest, ["init", "-q"])
    _git(dest, ["config", "user.email", "coffer@local"])
    _git(dest, ["config", "user.name", "coffer"])
    _git(dest, ["add", "-A"])
    _git(dest, ["commit", "-q", "-m", "coffer baseline", "--allow-empty"])


def capture_patch(workdir: Path, max_bytes: int = MAX_PATCH_BYTES) -> str:
    """Return a unified git diff (including new files) inside workdir."""
    if not _is_git_repo(workdir):
        return ""
    _git(workdir, ["add", "-N", "."])
    r = subprocess.run(
        ["git", "diff", "--binary"],
        cwd=str(workdir),
        stdin=subprocess.DEVNULL,
        capture_output=True,
        timeout=30,
    )
    if r.returncode != 0:
        return ""
    text = r.stdout.decode("utf-8", errors="replace")
    if len(text) > max_bytes:
        return text[:max_bytes]
    return text


def apply_patch(cwd: Path, patch: str) -> None:
    """Apply a unified git diff to cwd."""
    if not patch.strip():
        return
    if _is_git_repo(cwd):
        r = subprocess.run(
            ["git", "apply", "--whitespace=nowarn", "-"],
            cwd=str(cwd),
            input=patch.encode("utf-8"),
            capture_output=True,
            timeout=30,
        )
        if r.returncode != 0:
            raise RunnerError(
                f"git apply failed: {r.stderr.decode('utf-8', errors='replace').strip()}"
            )
        return
    # Non-git directory fallback: git apply works outside a repo with no --index.
    r = subprocess.run(
        ["git", "apply", "--whitespace=nowarn", "-"],
        cwd=str(cwd),
        input=patch.encode("utf-8"),
        capture_output=True,
        timeout=30,
    )
    if r.returncode != 0:
        raise RunnerError(
            f"Patch apply failed: {r.stderr.decode('utf-8', errors='replace').strip()}"
        )


def run_claude(
    prompt: str,
    cwd: Path,
    *,
    config_dir: Path | None = None,
    model: str | None = None,
    session: str | None = None,
    continue_session: bool = False,
    allow_account_switch: bool = False,
    permission_mode: str = "acceptEdits",
    timeout: int = 600,
) -> dict:
    """Run Claude Code non-interactively and return normalized result."""
    exe = find_claude()
    cmd = [exe, "-p", prompt, "--output-format", "json"]
    if permission_mode:
        cmd.extend(["--permission-mode", permission_mode])
    if model:
        cmd.extend(["--model", model])
    if session:
        cmd.extend(["--resume", session])
    elif continue_session:
        cmd.append("--continue")
    if allow_account_switch or session or continue_session:
        cmd.append("--allow-account-switch")
    env = os.environ.copy()
    if config_dir is not None:
        env["CLAUDE_CONFIG_DIR"] = str(config_dir)
    proc = subprocess.run(
        cmd,
        cwd=str(cwd),
        env=env,
        stdin=subprocess.DEVNULL,
        capture_output=True,
        text=True,
        timeout=timeout,
    )
    raw_out = proc.stdout.strip()
    text = raw_out
    session_id = None
    is_error = proc.returncode != 0
    if raw_out:
        try:
            doc = json.loads(raw_out)
            if isinstance(doc, dict):
                if isinstance(doc.get("result"), str):
                    text = doc["result"]
                session_id = doc.get("session_id")
                if doc.get("is_error") is True:
                    is_error = True
        except ValueError:
            pass
    return {
        "exit_code": 1 if is_error and proc.returncode == 0 else proc.returncode,
        "stdout": text,
        "stderr": proc.stderr.strip(),
        "session_id": session_id,
    }


def run_codex(
    prompt: str,
    cwd: Path,
    *,
    codex_home: Path | None = None,
    model: str | None = None,
    session: str | None = None,
    continue_session: bool = False,
    sandbox: str = "workspace-write",
    skip_git_check: bool = True,
    timeout: int = 600,
) -> dict:
    """Run Codex non-interactively and return normalized result."""
    try:
        exe = find_codex()
    except CodexError as e:
        raise RunnerError(str(e)) from None
    if session or continue_session:
        cmd = [exe, "exec", "resume", "--json"]
        if skip_git_check:
            cmd.append("--skip-git-repo-check")
        if model:
            cmd.extend(["-m", model])
        if session:
            cmd.append(session)
        else:
            cmd.append("--last")
        cmd.append(prompt)
    else:
        cmd = [exe, "exec", "--json", "-s", sandbox, "-C", str(cwd)]
        if skip_git_check:
            cmd.append("--skip-git-repo-check")
        if model:
            cmd.extend(["-m", model])
        cmd.append(prompt)
    env = os.environ.copy()
    if codex_home is not None:
        env["CODEX_HOME"] = str(codex_home)
    proc = subprocess.run(
        cmd,
        cwd=str(cwd),
        env=env,
        stdin=subprocess.DEVNULL,
        capture_output=True,
        text=True,
        timeout=timeout,
    )
    thread_id = None
    messages = []
    errors = []
    for line in proc.stdout.splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            ev = json.loads(line)
        except ValueError:
            continue
        if not isinstance(ev, dict):
            continue
        if ev.get("type") == "thread.started" and isinstance(ev.get("thread_id"), str):
            thread_id = ev["thread_id"]
        elif ev.get("type") == "item.completed":
            item = ev.get("item")
            if isinstance(item, dict) and item.get("type") == "agent_message":
                txt = item.get("text")
                if isinstance(txt, str):
                    messages.append(txt)
        elif ev.get("type") in ("error", "turn.failed"):
            msg = ev.get("message") or (ev.get("error") or {}).get("message")
            if isinstance(msg, str):
                errors.append(msg)
    text = "\n\n".join(messages).strip() if messages else proc.stdout.strip()
    stderr = proc.stderr.strip()
    if errors and not stderr:
        stderr = "\n".join(errors)
    return {
        "exit_code": proc.returncode,
        "stdout": text,
        "stderr": stderr,
        "session_id": thread_id,
    }


def _write_private(path: Path, data: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    fd, tmp = tempfile.mkstemp(dir=path.parent, prefix=".tmp-")
    try:
        os.fchmod(fd, 0o600)
        with os.fdopen(fd, "w") as f:
            f.write(data)
        os.replace(tmp, path)
    except BaseException:
        Path(tmp).unlink(missing_ok=True)
        raise


class ProfileStore:
    """Manages isolated local Claude Code / Codex profiles on one machine."""

    def __init__(self, root: Path | None = None):
        if root is None:
            env_dir = os.environ.get("COFFER_PROFILES_DIR")
            if env_dir:
                root = Path(env_dir)
            else:
                share = os.environ.get("XDG_DATA_HOME") or str(
                    Path.home() / ".local" / "share"
                )
                root = Path(share) / "coffer" / "profiles"
        self.root = root
        self.db_path = self.root / "profiles.json"
        self.lock_dir = self.root / ".locks"
        self.history_dir = self.root / ".history"

    def _load(self) -> dict:
        try:
            doc = json.loads(self.db_path.read_text())
            if isinstance(doc, dict) and isinstance(doc.get("profiles"), dict):
                doc.setdefault("default", None)
                return doc
        except (FileNotFoundError, ValueError):
            pass
        return {"default": None, "profiles": {}}

    def _save(self, doc: dict) -> None:
        _write_private(self.db_path, json.dumps(doc, indent=2) + "\n")

    @contextlib.contextmanager
    def _meta_lock(self):
        self.lock_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
        with open(self.lock_dir / "meta.lock", "a+") as f:
            fcntl.flock(f.fileno(), fcntl.LOCK_EX)
            try:
                yield
            finally:
                fcntl.flock(f.fileno(), fcntl.LOCK_UN)

    @contextlib.contextmanager
    def profile_lock(self, name: str):
        """Serialize concurrent executions using the same local profile."""
        self.lock_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
        with open(self.lock_dir / f"{name}.lock", "a+") as f:
            fcntl.flock(f.fileno(), fcntl.LOCK_EX)
            try:
                yield
            finally:
                fcntl.flock(f.fileno(), fcntl.LOCK_UN)

    def add(
        self,
        name: str,
        provider: str,
        *,
        pledge: int = 100,
        directory: str | None = None,
        launcher_cmd: str | None = None,
    ) -> dict:
        if provider not in ("claude", "codex"):
            raise RunnerError("provider must be claude or codex")
        if not name or not all(c.isalnum() or c in "._-" for c in name):
            raise RunnerError("profile name must use letters, digits, ., _ or -")
        if not 0 <= pledge <= 100:
            raise RunnerError("pledge must be 0-100")
        pdir = (
            Path(directory).expanduser().resolve()
            if directory
            else (self.root / provider / name).resolve()
        )
        pdir.mkdir(parents=True, exist_ok=True, mode=0o700)
        if provider == "claude" and launcher_cmd:
            self._install_claude_statusline(pdir, name, launcher_cmd)
        with self._meta_lock():
            doc = self._load()
            if name in doc["profiles"]:
                raise RunnerError(f"Profile '{name}' already exists")
            doc["profiles"][name] = {
                "provider": provider,
                "dir": str(pdir),
                "pledge_bp": pledge * 100,
                "last_served": 0,
                "quiet_until": 0,
                "reading": None,
            }
            self._save(doc)
        return {"name": name, **doc["profiles"][name]}

    @staticmethod
    def _install_claude_statusline(pdir: Path, name: str, launcher_cmd: str) -> None:
        settings_path = pdir / "settings.json"
        try:
            sdoc = json.loads(settings_path.read_text())
        except (FileNotFoundError, ValueError):
            sdoc = {}
        if not isinstance(sdoc, dict):
            return
        if not sdoc.get("statusLine"):
            sdoc["statusLine"] = {
                "type": "command",
                "command": f"{launcher_cmd} statusline --profile {name}",
            }
            _write_private(settings_path, json.dumps(sdoc, indent=2) + "\n")

    def get(self, name: str) -> dict:
        doc = self._load()
        entry = doc["profiles"].get(name)
        if not entry:
            raise RunnerError(f"Unknown profile '{name}'")
        return {"name": name, **entry}

    def remove(self, name: str) -> None:
        with self._meta_lock():
            doc = self._load()
            if name not in doc["profiles"]:
                raise RunnerError(f"Unknown profile '{name}'")
            del doc["profiles"][name]
            if doc.get("default") == name:
                doc["default"] = None
            self._save(doc)

    def set_pledge(self, name: str, percent: int) -> dict:
        if not 0 <= percent <= 100:
            raise RunnerError("pledge must be 0-100")
        with self._meta_lock():
            doc = self._load()
            if name not in doc["profiles"]:
                raise RunnerError(f"Unknown profile '{name}'")
            doc["profiles"][name]["pledge_bp"] = percent * 100
            self._save(doc)
            return {"name": name, **doc["profiles"][name]}

    def use(self, name: str) -> str | None:
        with self._meta_lock():
            doc = self._load()
            if name == "auto":
                doc["default"] = None
            else:
                if name not in doc["profiles"]:
                    raise RunnerError(f"Unknown profile '{name}'")
                doc["default"] = name
            self._save(doc)
            return doc["default"]

    def login(self, name: str) -> int:
        prof = self.get(name)
        env = os.environ.copy()
        if prof["provider"] == "claude":
            exe = find_claude()
            env["CLAUDE_CONFIG_DIR"] = prof["dir"]
            cmd = [exe, "auth", "login"]
        else:
            try:
                exe = find_codex()
            except CodexError as e:
                raise RunnerError(str(e)) from None
            env["CODEX_HOME"] = prof["dir"]
            cmd = [exe, "login"]
        return subprocess.run(cmd, env=env).returncode

    def record_reading(self, name: str, record: dict, *, attributed: bool = False) -> None:
        now = int(time.time())
        with self._meta_lock():
            doc = self._load()
            entry = doc["profiles"].get(name)
            if not entry:
                return
            if entry["provider"] != record["provider"]:
                return
            prev = entry.get("reading")
            if prev and prev.get("reset") == record["reset"]:
                if not attributed and record["remaining"] < prev.get("remaining", FULL):
                    entry["quiet_until"] = now + 60
            else:
                entry["quiet_until"] = 0
            entry["reading"] = {
                "remaining": record["remaining"],
                "reset": record["reset"],
                "observed": now,
                "blocked": bool(record["blocked"]),
            }
            self._save(doc)

    def find_by_dir(self, path: str) -> str | None:
        resolved = str(Path(path).expanduser().resolve())
        doc = self._load()
        for name, entry in doc["profiles"].items():
            if str(Path(entry["dir"]).resolve()) == resolved:
                return name
        return None

    def refresh_codex(self, name: str) -> dict | None:
        prof = self.get(name)
        if prof["provider"] != "codex":
            return prof.get("reading")
        old = os.environ.get("CODEX_HOME")
        os.environ["CODEX_HOME"] = prof["dir"]
        try:
            raw = read_rate_limits()
        except CodexError:
            return prof.get("reading")
        finally:
            if old is None:
                os.environ.pop("CODEX_HOME", None)
            else:
                os.environ["CODEX_HOME"] = old
        rec = parse_usage(raw, int(time.time()))
        self.record_reading(name, rec)
        return rec

    def list_profiles(self, *, refresh: bool = False) -> dict:
        now = int(time.time())
        doc = self._load()
        if refresh:
            for name, entry in list(doc["profiles"].items()):
                if entry["provider"] == "codex":
                    self.refresh_codex(name)
            doc = self._load()
        items = []
        for name, entry in sorted(doc["profiles"].items()):
            r = entry.get("reading") or {}
            pledge_bp = entry.get("pledge_bp", 0)
            # If no reading has been observed yet for a local profile, treat it as
            # optimistically having its pledge available until a reading arrives.
            if r:
                avail = donor_headroom(
                    pledge_bp=pledge_bp,
                    remaining=r.get("remaining"),
                    reset=r.get("reset"),
                    observed=r.get("observed"),
                    blocked=bool(r.get("blocked")),
                    quiet_until=entry.get("quiet_until", 0),
                    reserved_bp=0,
                    active_leases=0,
                    now=now,
                    fresh_ttl=7 * 86400,  # local profiles retain last known reading in window
                )
            else:
                avail = pledge_bp
            items.append(
                {
                    "name": name,
                    "provider": entry["provider"],
                    "dir": entry["dir"],
                    "pledge_bp": pledge_bp,
                    "available_bp": avail,
                    "default": doc.get("default") == name,
                    "last_served": entry.get("last_served", 0),
                    "reading": entry.get("reading"),
                }
            )
        return {"default": doc.get("default"), "profiles": items}

    def pick(self, provider: str = "auto", preferred: str | None = None) -> dict | None:
        listing = self.list_profiles(refresh=False)
        items = listing["profiles"]
        if provider in ("claude", "codex"):
            items = [p for p in items if p["provider"] == provider]
        target = preferred or listing.get("default")
        if target:
            for p in items:
                if p["name"] == target and p["available_bp"] > 0:
                    return p
        cands = [
            {
                "name": p["name"],
                "user_id": 0,
                "provider": p["provider"],
                "dir": p["dir"],
                "pledge_bp": p["pledge_bp"],
                "available_bp": p["available_bp"],
                "last_served": p["last_served"],
            }
            for p in items
        ]
        return pick_donor(cands, min_bp=1)

    def mark_blocked(self, name: str, cooldown: int = 300) -> None:
        now = int(time.time())
        with self._meta_lock():
            doc = self._load()
            entry = doc["profiles"].get(name)
            if not entry:
                return
            r = entry.get("reading") or {
                "remaining": 0,
                "reset": now + cooldown,
                "observed": now,
                "blocked": True,
            }
            r["blocked"] = True
            r["observed"] = now
            if r.get("reset", 0) <= now:
                r["reset"] = now + cooldown
            entry["reading"] = r
            entry["quiet_until"] = now + cooldown
            self._save(doc)

    def mark_served(self, name: str) -> None:
        with self._meta_lock():
            doc = self._load()
            if name in doc["profiles"]:
                doc["profiles"][name]["last_served"] = int(time.time())
                self._save(doc)

    # Workspace continuation history for cross-profile / cross-provider --continue

    def _history_file(self, cwd: Path) -> Path:
        key = hashlib.sha256(str(cwd.resolve()).encode()).hexdigest()[:16]
        return self.history_dir / f"{key}.json"

    def load_last_turn(self, cwd: Path) -> dict | None:
        try:
            doc = json.loads(self._history_file(cwd).read_text())
            if isinstance(doc, dict):
                return doc
        except (FileNotFoundError, ValueError):
            pass
        return None

    def save_last_turn(
        self,
        cwd: Path,
        *,
        provider: str,
        profile: str,
        session_id: str | None,
        prompt: str,
        stdout: str,
    ) -> None:
        self.history_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
        summary = stdout[:2000]
        _write_private(
            self._history_file(cwd),
            json.dumps(
                {
                    "provider": provider,
                    "profile": profile,
                    "session_id": session_id,
                    "prompt": prompt[:1000],
                    "summary": summary,
                    "at": int(time.time()),
                },
                indent=2,
            ),
        )
