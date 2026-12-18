"""ai-pool: local reporter for the AI plan pool. Python 3.10+ standard library.

  ai-pool pair https://pool.example.com     pair once through your signed-in browser
  ai-pool report < usage.json               send one normalized reading
  ai-pool statusline [--then CMD]           Claude statusLine hook; reports, then runs CMD
  ai-pool install-statusline                add the hook if you have no statusLine yet
  ai-pool codex-once [--quiet]              read Codex limits via your Codex CLI and report
  ai-pool install-codex                     run codex-once every 2 minutes (user timer)
  ai-pool uninstall-codex                   remove that schedule
  ai-pool status [--json]                   your offer and the team counts
  ai-pool unpair                            revoke this device's token

Only {provider, remaining, reset, blocked} leaves the machine. The token lives in
$AI_POOL_CONFIG_DIR or ~/.config/ai-pool/config.json with mode 600.
"""

from __future__ import annotations

import argparse
import json
import os
import platform
import secrets
import shlex
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request
import webbrowser
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import scheduler  # noqa: E402
from codex_probe import CodexError, find_codex, read_rate_limits  # noqa: E402
from usage import parse_usage  # noqa: E402

THROTTLE = 30  # seconds between identical-provider reports from the statusline


def config_dir() -> Path:
    if os.environ.get("AI_POOL_CONFIG_DIR"):
        return Path(os.environ["AI_POOL_CONFIG_DIR"])
    base = os.environ.get("XDG_CONFIG_HOME") or str(Path.home() / ".config")
    return Path(base) / "ai-pool"


def write_private(path: Path, data: str) -> None:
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


def load_config() -> dict:
    path = config_dir() / "config.json"
    try:
        doc = json.loads(path.read_text())
    except FileNotFoundError:
        raise SystemExit("Not paired. Run: ai-pool pair https://YOUR-POOL") from None
    if path.stat().st_mode & 0o077:
        raise SystemExit(f"{path} is readable by others. Run: chmod 600 {path}")
    return doc


def check_url(url: str) -> str:
    p = urllib.parse.urlsplit(url.rstrip("/"))
    local = p.hostname in ("127.0.0.1", "localhost")
    if p.scheme != "https" and not (p.scheme == "http" and local):
        raise SystemExit("Pool URL must start with https://")
    if p.query or p.fragment or p.username:
        raise SystemExit("Give the pool's base URL only.")
    return f"{p.scheme}://{p.netloc}{p.path}".rstrip("/")


def call(url: str, path: str, body=None, token: str | None = None, timeout: float = 10):
    headers = {"Accept": "application/json"}
    data = None
    if body is not None:
        data = json.dumps(body).encode()
        headers["Content-Type"] = "application/json"
    req = urllib.request.Request(
        url + path, data=data, headers=headers, method="POST" if data else "GET"
    )
    try:
        if token:
            req.add_unredirected_header("Authorization", "Bearer " + token)
        with urllib.request.urlopen(req, timeout=timeout) as r:
            return r.status, json.load(r)
    except urllib.error.HTTPError as e:
        try:
            return e.code, json.load(e)
        except ValueError:
            return e.code, {"error": f"HTTP {e.code}"}


def cmd_pair(args) -> int:
    url = check_url(args.url)
    token = secrets.token_urlsafe(32)
    name = args.name or (platform.node().split(".")[0] or "device")[:40]
    status, doc = call(url, "/api/pair/start", {"token": token, "name": name})
    if status != 200:
        raise SystemExit(f"Pairing refused: {doc.get('error')}")
    print(
        f"Open {doc['verify_url']} while signed in and enter code {doc['user_code']}",
        flush=True,
    )
    if not os.environ.get("AI_POOL_NO_BROWSER"):
        webbrowser.open(doc["verify_url"])
    deadline = time.time() + doc["expires_in"]
    while time.time() < deadline:
        status, poll = call(url, "/api/pair/poll", {}, token)
        if status == 200 and poll.get("state") == "approved":
            write_private(
                config_dir() / "config.json", json.dumps({"url": url, "token": token})
            )
            print(
                f"Paired {name}. Revoke it any time from the dashboard or with: ai-pool unpair"
            )
            return 0
        if status != 200:
            raise SystemExit(f"Pairing failed: {poll.get('error')}")
        time.sleep(doc.get("interval", 2))
    raise SystemExit("Pairing code expired. Run ai-pool pair again.")


def send_reading(raw: str, quiet: bool, throttle: bool, timeout: float) -> dict | None:
    record = parse_usage(raw, int(time.time()))
    reading = {k: record[k] for k in ("provider", "remaining", "reset", "blocked")}
    state_path = config_dir() / "last-report.json"
    if throttle:
        try:
            last = json.loads(state_path.read_text())
            if (
                last.get("reading") == reading
                and time.time() - last.get("at", 0) < THROTTLE
            ):
                return last.get("status")
        except (FileNotFoundError, ValueError):
            pass
    cfg = load_config()
    status, doc = call(cfg["url"], "/api/report", reading, cfg["token"], timeout)
    if status != 200:
        if not quiet:
            print(f"Report refused: {doc.get('error')}", file=sys.stderr)
        return None
    write_private(
        state_path, json.dumps({"reading": reading, "at": time.time(), "status": doc})
    )
    return doc


def cmd_report(args) -> int:
    try:
        doc = send_reading(sys.stdin.read(), args.quiet, throttle=False, timeout=10)
    except ValueError as e:
        raise SystemExit(f"Unrecognized usage data: {e}") from None
    if doc is None:
        return 1
    if not args.quiet:
        print(json.dumps(doc, indent=2))
    return 0


def cmd_statusline(args) -> int:
    raw = sys.stdin.read()
    summary = "pool: no reading"
    try:
        doc = send_reading(raw, quiet=True, throttle=True, timeout=2)
        if doc:
            team = doc["team"]
            summary = f"pool: {team['with_headroom']['claude']}/{team['pledged']['claude']} ready"
    except (ValueError, OSError, SystemExit, KeyError):
        pass  # A status line must never fail because the pool is down.
    if args.then:
        out = subprocess.run(
            args.then, shell=True, input=raw, text=True, capture_output=True
        )
        sys.stdout.write(out.stdout)
    else:
        print(summary)
    return 0


def claude_settings() -> Path:
    base = os.environ.get("CLAUDE_CONFIG_DIR") or str(Path.home() / ".claude")
    return Path(base) / "settings.json"


def self_command() -> str:
    launcher = os.environ.get("AI_POOL_LAUNCHER")
    if launcher:
        return shlex.quote(launcher)
    return f"{shlex.quote(sys.executable)} {shlex.quote(str(Path(__file__).resolve()))}"


def cmd_install_statusline(args) -> int:
    path = claude_settings()
    try:
        doc = json.loads(path.read_text())
    except FileNotFoundError:
        doc = {}
    if not isinstance(doc, dict):
        raise SystemExit(f"{path} is not a JSON object; left unchanged.")
    existing = doc.get("statusLine")
    if existing:
        current = existing.get("command") if isinstance(existing, dict) else None
        print(f"You already have a statusLine in {path}; left unchanged.")
        if current:
            print("To keep it and also report, set its command to:")
            print(f"  {self_command()} statusline --then {shlex.quote(current)}")
        return 1
    doc["statusLine"] = {"type": "command", "command": f"{self_command()} statusline"}
    write_private(path, json.dumps(doc, indent=2) + "\n")
    print(
        f"Added statusLine to {path}. Start a new Claude Code session to begin reporting."
    )
    return 0


def self_argv() -> list[str]:
    launcher = os.environ.get("AI_POOL_LAUNCHER")
    if launcher:
        return [os.path.abspath(launcher)]
    return [sys.executable, "-I", "-B", str(Path(__file__).resolve())]


def codex_offered(cfg: dict) -> bool:
    status, doc = call(cfg["url"], "/api/status", token=cfg["token"])
    if status != 200:
        raise SystemExit(f"Status refused: {doc.get('error')}")
    mine = doc.get("mine", {}).get("codex") or {}
    return bool(mine.get("pledge_bp"))


def cmd_codex_once(args) -> int:
    cfg = load_config()
    if not codex_offered(cfg):
        # Nothing is read from Codex unless you offer some of it on the dashboard.
        if not args.quiet:
            print("You are not offering Codex; nothing read.")
        return 0
    try:
        raw = read_rate_limits()
    except CodexError as e:
        raise SystemExit(str(e)) from None
    try:
        doc = send_reading(raw, args.quiet, throttle=False, timeout=10)
    except ValueError as e:
        raise SystemExit(f"Unusable Codex reading: {e}") from None
    if doc is None:
        return 1
    if not args.quiet:
        m = doc["mine"]["codex"]
        print(f"Reported Codex. You offer {m['pledge_bp'] / 100:g}%.")
    return 0


def cmd_install_codex(args) -> int:
    load_config()
    try:
        codex = find_codex()
    except CodexError as e:
        raise SystemExit(str(e)) from None
    env = {"PATH": os.environ.get("PATH", os.defpath), "AI_POOL_CODEX": codex}
    for key in ("AI_POOL_CONFIG_DIR", "XDG_CONFIG_HOME", "CODEX_HOME"):
        if os.environ.get(key):
            env[key] = os.environ[key]
    try:
        print(scheduler.install(self_argv() + ["codex-once", "--quiet"], env))
    except (RuntimeError, ValueError, OSError, subprocess.SubprocessError) as e:
        scheduler.uninstall()
        raise SystemExit(f"Could not schedule Codex readings: {e}") from None
    print(
        "Codex is read every 2 minutes only while you offer it. Undo: ai-pool uninstall-codex"
    )
    return 0


def cmd_uninstall_codex(args) -> int:
    print(
        "Removed the Codex schedule."
        if scheduler.uninstall()
        else "No Codex schedule installed."
    )
    return 0


def cmd_status(args) -> int:
    cfg = load_config()
    status, doc = call(cfg["url"], "/api/status", token=cfg["token"])
    if status != 200:
        raise SystemExit(f"Status refused: {doc.get('error')}")
    if args.json:
        print(json.dumps(doc, indent=2))
        return 0
    print(f"Signed in as {doc['me']}. {doc['team']['members']} members.")
    for p, m in doc["mine"].items():
        print(
            f"{p}: you offer {m['pledge_bp'] / 100:g}%; team offering {doc['team']['pledged'][p]}, "
            f"with capacity now {doc['team']['with_headroom'][p]}"
        )
    return 0


def cmd_unpair(args) -> int:
    if scheduler.uninstall():
        print("Removed the Codex schedule.")
    cfg = load_config()
    status, doc = call(cfg["url"], "/api/device/revoke", {}, cfg["token"])
    (config_dir() / "config.json").unlink()
    (config_dir() / "last-report.json").unlink(missing_ok=True)
    print(
        "Unpaired."
        if status == 200
        else f"Removed local token; server said: {doc.get('error')}"
    )
    return 0


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="ai-pool", description="AI plan pool reporter")
    sub = ap.add_subparsers(dest="cmd", required=True)
    p = sub.add_parser("pair")
    p.add_argument("url")
    p.add_argument("--name")
    p.set_defaults(fn=cmd_pair)
    p = sub.add_parser("report")
    p.add_argument("--quiet", action="store_true")
    p.set_defaults(fn=cmd_report)
    p = sub.add_parser("statusline")
    p.add_argument(
        "--then", help="your existing statusLine command; its output is shown unchanged"
    )
    p.set_defaults(fn=cmd_statusline)
    sub.add_parser("install-statusline").set_defaults(fn=cmd_install_statusline)
    p = sub.add_parser("codex-once")
    p.add_argument("--quiet", action="store_true")
    p.set_defaults(fn=cmd_codex_once)
    sub.add_parser("install-codex").set_defaults(fn=cmd_install_codex)
    sub.add_parser("uninstall-codex").set_defaults(fn=cmd_uninstall_codex)
    p = sub.add_parser("status")
    p.add_argument("--json", action="store_true")
    p.set_defaults(fn=cmd_status)
    sub.add_parser("unpair").set_defaults(fn=cmd_unpair)
    args = ap.parse_args(argv)
    try:
        return args.fn(args)
    except urllib.error.URLError as e:
        raise SystemExit(f"Pool unreachable: {e.reason}") from None


if __name__ == "__main__":
    sys.exit(main())
