"""coffer: team AI pool CLI and reporter. Python 3.10+ standard library.

  coffer pair https://pool.example.com     pair once through your signed-in browser
  coffer run "PROMPT"                      run a task using spare local or team capacity
  coffer worker [--once]                   serve pooled tasks on this machine
  coffer install-worker                    run the pool worker in the background
  coffer uninstall-worker                  stop the background pool worker
  coffer profile add|login|list|pledge|remove   manage local multi-account profiles
  coffer use <name|auto>                   prefer a local profile or auto-select
  coffer status [--json]                   your offer, headroom and team capacity
  coffer report < usage.json               send one normalized reading
  coffer statusline [--then CMD]           Claude statusLine hook; reports, then runs CMD
  coffer install-statusline                add the hook if you have no statusLine yet
  coffer codex-once [--quiet]              read Codex limits via your Codex CLI and report
  coffer install-codex                     run codex-once every 2 minutes (user timer)
  coffer uninstall-codex                   remove that schedule
  coffer unpair                            revoke this device's token

Only {provider, remaining, reset, blocked} leaves the laptop for monitoring.
The token lives in $COFFER_CONFIG_DIR or ~/.config/coffer/config.json with mode 600.
"""

from __future__ import annotations

import argparse
import json
import os
import platform
import secrets
import shlex
import shutil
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
from runner import (  # noqa: E402
    ProfileStore,
    RunnerError,
    apply_patch,
    capture_patch,
    find_claude,
    looks_rate_limited,
    pack_workspace,
    run_claude,
    run_codex,
    unpack_workspace,
)
from usage import parse_usage  # noqa: E402

THROTTLE = 30  # seconds between identical-provider reports from the statusline


def config_dir() -> Path:
    if os.environ.get("COFFER_CONFIG_DIR"):
        return Path(os.environ["COFFER_CONFIG_DIR"])
    base = os.environ.get("XDG_CONFIG_HOME") or str(Path.home() / ".config")
    return Path(base) / "coffer"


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


def has_config() -> bool:
    return (config_dir() / "config.json").exists()


def load_config() -> dict:
    path = config_dir() / "config.json"
    try:
        doc = json.loads(path.read_text())
    except FileNotFoundError:
        raise SystemExit("Not paired. Run: coffer pair https://YOUR-POOL") from None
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
    if not os.environ.get("COFFER_NO_BROWSER"):
        webbrowser.open(doc["verify_url"])
    deadline = time.time() + doc["expires_in"]
    while time.time() < deadline:
        status, poll = call(url, "/api/pair/poll", {}, token)
        if status == 200 and poll.get("state") == "approved":
            write_private(
                config_dir() / "config.json", json.dumps({"url": url, "token": token})
            )
            print(
                f"Paired {name}. Revoke it any time from the dashboard or with: coffer unpair"
            )
            return 0
        if status != 200:
            raise SystemExit(f"Pairing failed: {poll.get('error')}")
        time.sleep(doc.get("interval", 2))
    raise SystemExit("Pairing code expired. Run coffer pair again.")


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
    summary = "coffer: no reading"
    try:
        rec = parse_usage(raw, int(time.time()))
        store = ProfileStore()
        prof_name = args.profile
        if not prof_name and os.environ.get("CLAUDE_CONFIG_DIR"):
            prof_name = store.find_by_dir(os.environ["CLAUDE_CONFIG_DIR"])
        if prof_name:
            store.record_reading(prof_name, rec)
            summary = f"coffer: {prof_name} {rec['remaining'] / 100:g}% left"
        if has_config():
            doc = send_reading(raw, quiet=True, throttle=True, timeout=2)
            if doc:
                team = doc["team"]
                summary = f"coffer: {team['with_headroom']['claude']}/{team['pledged']['claude']} ready"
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
    launcher = os.environ.get("COFFER_LAUNCHER")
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
    launcher = os.environ.get("COFFER_LAUNCHER")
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
    env = {"PATH": os.environ.get("PATH", os.defpath), "COFFER_CODEX": codex}
    for key in ("COFFER_CONFIG_DIR", "XDG_CONFIG_HOME", "CODEX_HOME"):
        if os.environ.get(key):
            env[key] = os.environ[key]
    try:
        print(scheduler.install(self_argv() + ["codex-once", "--quiet"], env))
    except (RuntimeError, ValueError, OSError, subprocess.SubprocessError) as e:
        scheduler.uninstall()
        raise SystemExit(f"Could not schedule Codex readings: {e}") from None
    print(
        "Codex is read every 2 minutes only while you offer it. Undo: coffer uninstall-codex"
    )
    return 0


def cmd_uninstall_codex(args) -> int:
    print(
        "Removed the Codex schedule."
        if scheduler.uninstall()
        else "No Codex schedule installed."
    )
    return 0


def _detect_worker_providers(explicit: str | None) -> list[str]:
    if explicit:
        provs = [p.strip() for p in explicit.split(",") if p.strip()]
        for p in provs:
            if p not in ("claude", "codex"):
                raise SystemExit("Provider must be claude or codex.")
        return list(dict.fromkeys(provs))
    provs = []
    try:
        find_claude()
        provs.append("claude")
    except RunnerError:
        pass
    try:
        find_codex()
        provs.append("codex")
    except CodexError:
        pass
    if not provs:
        raise SystemExit(
            "Neither claude nor codex CLI found on PATH. Install at least one first."
        )
    return provs


def _run_worker_job(
    job: dict, claude_mode: str, codex_sandbox: str
) -> dict:
    workdir = Path(tempfile.mkdtemp(prefix="coffer-job-"))
    try:
        has_bundle = bool(job.get("bundle_b64"))
        if has_bundle:
            unpack_workspace(job["bundle_b64"], workdir)
        prov = job["provider"]
        model = job.get("model")
        prompt = job["prompt"]
        if prov == "claude":
            res = run_claude(
                prompt, workdir, model=model, permission_mode=claude_mode
            )
        else:
            res = run_codex(
                prompt, workdir, model=model, sandbox=codex_sandbox, skip_git_check=True
            )
        patch = capture_patch(workdir) if has_bundle else ""
        reading = None
        if prov == "codex":
            try:
                raw = read_rate_limits()
                rec = parse_usage(raw, int(time.time()))
                reading = {
                    k: rec[k] for k in ("provider", "remaining", "reset", "blocked")
                }
            except (CodexError, ValueError):
                pass
        return {
            "job_id": job["id"],
            "exit_code": res["exit_code"],
            "stdout": res["stdout"],
            "stderr": res["stderr"],
            "patch": patch,
            "reading": reading,
        }
    except (RunnerError, OSError, subprocess.SubprocessError) as e:
        return {
            "job_id": job["id"],
            "exit_code": 1,
            "stdout": "",
            "stderr": "",
            "patch": "",
            "error": str(e),
        }
    finally:
        shutil.rmtree(workdir, ignore_errors=True)


def cmd_worker(args) -> int:
    cfg = load_config()
    provs = _detect_worker_providers(args.provider)
    wait_s = args.poll_wait
    if not args.quiet:
        print(
            f"Coffer worker online for {', '.join(provs)} ({cfg['url']}).",
            flush=True,
        )
    while True:
        status, doc = call(
            cfg["url"],
            "/api/worker/claim",
            {"providers": provs, "wait_s": 0 if args.once else wait_s},
            cfg["token"],
            timeout=max(15, wait_s + 10),
        )
        if status != 200:
            if args.once:
                raise SystemExit(f"Worker claim refused: {doc.get('error')}")
            print(f"Worker error: {doc.get('error')}", file=sys.stderr, flush=True)
            time.sleep(3)
            continue
        job = doc.get("job")
        if job:
            if not args.quiet:
                print(
                    f"Running job {job['id']} ({job['provider']})",
                    flush=True,
                )
            payload = _run_worker_job(job, args.claude_mode, args.codex_sandbox)
            cst, cdoc = call(
                cfg["url"],
                "/api/worker/complete",
                payload,
                cfg["token"],
                timeout=30,
            )
            if cst != 200:
                print(
                    f"Failed to report job {job['id']}: {cdoc.get('error')}",
                    file=sys.stderr,
                    flush=True,
                )
            elif not args.quiet:
                print(
                    f"Finished job {job['id']}: {cdoc.get('status')}",
                    flush=True,
                )
            if args.once:
                return 0 if payload.get("exit_code", 1) == 0 else 1
        elif args.once:
            if not args.quiet:
                print("No matching queued jobs.")
            return 0


def cmd_install_worker(args) -> int:
    load_config()
    provs = _detect_worker_providers(args.provider)
    env = {"PATH": os.environ.get("PATH", os.defpath)}
    for key in (
        "COFFER_CONFIG_DIR",
        "XDG_CONFIG_HOME",
        "CLAUDE_CONFIG_DIR",
        "CODEX_HOME",
        "COFFER_CLAUDE",
        "COFFER_CODEX",
    ):
        if os.environ.get(key):
            env[key] = os.environ[key]
    argv = self_argv() + [
        "worker",
        "--quiet",
        "--provider",
        ",".join(provs),
        "--claude-mode",
        args.claude_mode,
        "--codex-sandbox",
        args.codex_sandbox,
    ]
    try:
        print(scheduler.install_worker(argv, env))
    except (RuntimeError, ValueError, OSError, subprocess.SubprocessError) as e:
        scheduler.uninstall_worker()
        raise SystemExit(f"Could not install worker service: {e}") from None
    print(f"Pool worker enabled for {', '.join(provs)}. Undo: coffer uninstall-worker")
    return 0


def cmd_uninstall_worker(args) -> int:
    print(
        "Removed the pool worker."
        if scheduler.uninstall_worker()
        else "No pool worker installed."
    )
    return 0


def cmd_profile(args) -> int:
    store = ProfileStore()
    sub = args.profile_cmd
    if sub == "add":
        prof = store.add(
            args.name,
            args.provider,
            pledge=args.pledge,
            directory=args.dir,
            launcher_cmd=self_command(),
        )
        print(
            f"Added profile {prof['name']} ({prof['provider']}, {prof['pledge_bp'] // 100}% offered) at {prof['dir']}"
        )
        print(f"Sign in once with: coffer profile login {prof['name']}")
        return 0
    if sub == "login":
        return store.login(args.name)
    if sub == "pledge":
        prof = store.set_pledge(args.name, args.percent)
        print(f"{prof['name']}: {prof['pledge_bp'] // 100}% offered")
        return 0
    if sub == "remove":
        store.remove(args.name)
        print(f"Removed profile {args.name}.")
        return 0
    listing = store.list_profiles(refresh=getattr(args, "refresh", False))
    if getattr(args, "json", False):
        print(json.dumps(listing, indent=2))
        return 0
    if not listing["profiles"]:
        print("No local profiles configured. Add one with: coffer profile add work --provider claude")
        return 0
    for p in listing["profiles"]:
        mark = "*" if p["default"] else " "
        r = p["reading"]
        rem = f"{r['remaining'] / 100:g}% left" if r else "unreported"
        print(
            f"{mark} {p['name']} ({p['provider']}): {rem}, "
            f"offer {p['pledge_bp'] // 100}%, available {p['available_bp'] / 100:g}%"
        )
    return 0


def cmd_use(args) -> int:
    store = ProfileStore()
    selected = store.use(args.name)
    print(f"Active local profile: {selected or 'auto'}")
    return 0


def _read_prompt(args) -> str:
    raw = " ".join(args.prompt).strip()
    if raw == "-":
        raw = sys.stdin.read().strip()
    elif not raw and not sys.stdin.isatty():
        raw = sys.stdin.read().strip()
    if not raw:
        raise SystemExit("Provide a prompt: coffer run \"Finish implementing the dashboard\"")
    return raw


def _context_prefix(last_turn: dict) -> str:
    return (
        f"[Continuing prior Coffer session from {last_turn.get('provider')} "
        f"({last_turn.get('profile')}):\n"
        f"Previous prompt: {last_turn.get('prompt', '')}\n"
        f"Previous result: {last_turn.get('summary', '')}]\n\n"
    )


def _run_local(args, prompt: str, store: ProfileStore) -> int | None:
    cwd = Path.cwd()
    last_turn = store.load_last_turn(cwd) if args.continue_session and not args.session else None
    tried: set[str] = set()
    preferred = args.profile
    while True:
        if preferred:
            prof = store.get(preferred)
            if prof["name"] in tried:
                return None
            if args.provider != "auto" and prof["provider"] != args.provider:
                raise SystemExit(
                    f"Profile {prof['name']} is {prof['provider']}, not {args.provider}."
                )
        else:
            listing = store.list_profiles(refresh=False)
            # Exclude profiles we already retried in this run.
            avail = [
                p
                for p in listing["profiles"]
                if p["name"] not in tried
                and (args.provider == "auto" or p["provider"] == args.provider)
                and p["available_bp"] > 0
            ]
            if not avail:
                return None
            sticky = (
                last_turn.get("profile")
                if args.continue_session and last_turn
                else None
            )
            prof = next((p for p in avail if p["name"] == sticky), None)
            if not prof:
                prof = store.pick(args.provider, preferred=None)
            if not prof or prof["name"] in tried:
                # Pick manually from remaining untried profiles
                prof = avail[0]
        tried.add(prof["name"])
        prov = prof["provider"]
        pdir = Path(prof["dir"])

        # Build prompt / native resume arguments for this profile.
        use_prompt = prompt
        resume_id = args.session
        use_continue = False
        if not resume_id and args.continue_session and last_turn:
            if (
                last_turn.get("provider") == prov
                and last_turn.get("profile") == prof["name"]
                and last_turn.get("session_id")
            ):
                resume_id = last_turn["session_id"]
            else:
                use_prompt = _context_prefix(last_turn) + prompt

        with store.profile_lock(prof["name"]):
            if prov == "claude":
                res = run_claude(
                    use_prompt,
                    cwd,
                    config_dir=pdir,
                    model=args.model,
                    session=resume_id,
                    continue_session=use_continue,
                    allow_account_switch=bool(resume_id or use_continue),
                    permission_mode=args.claude_mode,
                )
            else:
                res = run_codex(
                    use_prompt,
                    cwd,
                    codex_home=pdir,
                    model=args.model,
                    session=resume_id,
                    continue_session=use_continue,
                    sandbox=args.codex_sandbox,
                    skip_git_check=True,
                )
            if looks_rate_limited(res) and not preferred:
                store.mark_blocked(prof["name"])
                continue
            store.mark_served(prof["name"])
            if prov == "codex":
                store.refresh_codex(prof["name"])
            store.save_last_turn(
                cwd,
                provider=prov,
                profile=prof["name"],
                session_id=res.get("session_id"),
                prompt=prompt,
                stdout=res.get("stdout", ""),
            )
        if args.json:
            print(
                json.dumps(
                    {
                        "mode": "local",
                        "profile": prof["name"],
                        "provider": prov,
                        **res,
                    },
                    indent=2,
                )
            )
        else:
            if res["stdout"]:
                print(res["stdout"])
            if res["stderr"]:
                print(res["stderr"], file=sys.stderr)
        return 0 if res["exit_code"] == 0 else res["exit_code"]


def _run_remote(args, prompt: str, store: ProfileStore) -> int:
    cfg = load_config()
    cwd = Path.cwd()
    last_turn = store.load_last_turn(cwd) if args.continue_session else None
    send_prompt = (_context_prefix(last_turn) + prompt) if last_turn else prompt
    bundle = None if args.no_repo else pack_workspace(cwd)
    status, doc = call(
        cfg["url"],
        "/api/jobs",
        {
            "provider": args.provider,
            "prompt": send_prompt,
            "model": args.model,
            "bundle_b64": bundle,
        },
        cfg["token"],
        timeout=30,
    )
    if status != 200:
        raise SystemExit(f"Pool refused job: {doc.get('error')}")
    job_id = doc["job_id"]
    if not args.json:
        print(f"Queued pool job {job_id} ({doc['provider']})...", file=sys.stderr, flush=True)
    while True:
        gst, job = call(cfg["url"], f"/api/jobs/{job_id}", token=cfg["token"], timeout=15)
        if gst != 200:
            raise SystemExit(f"Failed polling job {job_id}: {job.get('error')}")
        if job["status"] in ("completed", "failed", "cancelled"):
            break
        time.sleep(1)
    patch = job.get("patch") or ""
    patch_path = None
    if patch.strip():
        patch_dir = cwd / ".coffer"
        patch_dir.mkdir(parents=True, exist_ok=True)
        patch_path = patch_dir / "last.patch"
        patch_path.write_text(patch)
        if args.apply:
            apply_patch(cwd, patch)
    store.save_last_turn(
        cwd,
        provider=job["provider"],
        profile=f"team:{job.get('donor') or 'pool'}",
        session_id=None,
        prompt=prompt,
        stdout=job.get("stdout") or "",
    )
    if args.json:
        print(
            json.dumps(
                {
                    "mode": "remote",
                    "patch_file": str(patch_path) if patch_path else None,
                    "applied": bool(args.apply and patch.strip()),
                    **job,
                },
                indent=2,
            )
        )
    else:
        if job.get("donor"):
            print(
                f"Executed via {job['donor']} ({job['provider']}).",
                file=sys.stderr,
            )
        if job.get("stdout"):
            print(job["stdout"])
        if job.get("stderr"):
            print(job["stderr"], file=sys.stderr)
        if job.get("error"):
            print(job["error"], file=sys.stderr)
        if patch.strip():
            if args.apply:
                print(f"Applied patch from {patch_path}.", file=sys.stderr)
            else:
                print(
                    f"Changes saved to {patch_path}. Apply with: git apply {patch_path}",
                    file=sys.stderr,
                )
    if job["status"] != "completed":
        return job.get("exit_code") or 1
    return 0


def cmd_run(args) -> int:
    prompt = _read_prompt(args)
    store = ProfileStore()
    if args.local and args.remote:
        raise SystemExit("Choose either --local or --remote, not both.")
    has_local = bool(store.list_profiles(refresh=False)["profiles"])
    if args.profile or (has_local and not args.remote):
        code = _run_local(args, prompt, store)
        if code is not None:
            return code
        if args.local or args.profile or not has_config():
            raise SystemExit(
                "No local profile has available capacity above its protected floor."
            )
    return _run_remote(args, prompt, store)


def cmd_status(args) -> int:
    cfg = load_config()
    status, doc = call(cfg["url"], "/api/status", token=cfg["token"])
    if status != 200:
        raise SystemExit(f"Status refused: {doc.get('error')}")
    if args.json:
        print(json.dumps(doc, indent=2))
        return 0
    print(f"Signed in as {doc['me']}. {doc['team']['members']} members.")
    workers = doc["team"].get("workers", {})
    avail = doc["team"].get("available_bp", {})
    for p, m in doc["mine"].items():
        w = workers.get(p, 0)
        av = avail.get(p, 0)
        print(
            f"{p}: you offer {m['pledge_bp'] / 100:g}%; team offering {doc['team']['pledged'][p]}, "
            f"with capacity now {doc['team']['with_headroom'][p]} ({av / 100:g}% spare, {w} workers)"
        )
    return 0


def cmd_unpair(args) -> int:
    if scheduler.uninstall():
        print("Removed the Codex schedule.")
    if scheduler.uninstall_worker():
        print("Removed the pool worker.")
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
    ap = argparse.ArgumentParser(prog="coffer", description="Coffer AI pool CLI")
    sub = ap.add_subparsers(dest="cmd", required=True)
    p = sub.add_parser("pair")
    p.add_argument("url")
    p.add_argument("--name")
    p.set_defaults(fn=cmd_pair)

    p = sub.add_parser("run")
    p.add_argument("prompt", nargs="*")
    p.add_argument("--provider", choices=("auto", "claude", "codex"), default="auto")
    p.add_argument("--profile")
    p.add_argument("--local", action="store_true")
    p.add_argument("--remote", action="store_true")
    p.add_argument("--model")
    p.add_argument("--session")
    p.add_argument("-c", "--continue", dest="continue_session", action="store_true")
    p.add_argument("--apply", action="store_true")
    p.add_argument("--no-repo", action="store_true")
    p.add_argument("--claude-mode", default="acceptEdits")
    p.add_argument("--codex-sandbox", default="workspace-write")
    p.add_argument("--json", action="store_true")
    p.set_defaults(fn=cmd_run)

    p = sub.add_parser("worker")
    p.add_argument("--provider", help="Comma-separated providers: claude,codex")
    p.add_argument("--claude-mode", default="acceptEdits")
    p.add_argument("--codex-sandbox", default="workspace-write")
    p.add_argument("--once", action="store_true")
    p.add_argument("--quiet", action="store_true")
    p.add_argument("--poll-wait", type=int, default=5)
    p.set_defaults(fn=cmd_worker)

    p = sub.add_parser("install-worker")
    p.add_argument("--provider", help="Comma-separated providers: claude,codex")
    p.add_argument("--claude-mode", default="acceptEdits")
    p.add_argument("--codex-sandbox", default="workspace-write")
    p.set_defaults(fn=cmd_install_worker)
    sub.add_parser("uninstall-worker").set_defaults(fn=cmd_uninstall_worker)

    p = sub.add_parser("profile")
    psub = p.add_subparsers(dest="profile_cmd", required=True)
    pa = psub.add_parser("add")
    pa.add_argument("name")
    pa.add_argument("--provider", choices=("claude", "codex"), required=True)
    pa.add_argument("--pledge", type=int, default=100)
    pa.add_argument("--dir")
    pa.set_defaults(fn=cmd_profile)
    pl = psub.add_parser("login")
    pl.add_argument("name")
    pl.set_defaults(fn=cmd_profile)
    pls = psub.add_parser("list")
    pls.add_argument("--refresh", action="store_true")
    pls.add_argument("--json", action="store_true")
    pls.set_defaults(fn=cmd_profile)
    pp = psub.add_parser("pledge")
    pp.add_argument("name")
    pp.add_argument("percent", type=int)
    pp.set_defaults(fn=cmd_profile)
    pr = psub.add_parser("remove")
    pr.add_argument("name")
    pr.set_defaults(fn=cmd_profile)

    p = sub.add_parser("profiles")
    p.add_argument("--refresh", action="store_true")
    p.add_argument("--json", action="store_true")
    p.set_defaults(fn=cmd_profile, profile_cmd="list")

    p = sub.add_parser("use")
    p.add_argument("name")
    p.set_defaults(fn=cmd_use)

    p = sub.add_parser("report")
    p.add_argument("--quiet", action="store_true")
    p.set_defaults(fn=cmd_report)

    p = sub.add_parser("statusline")
    p.add_argument(
        "--then", help="your existing statusLine command; its output is shown unchanged"
    )
    p.add_argument("--profile", help="local profile name to update")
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
    except RunnerError as e:
        raise SystemExit(str(e)) from None
    except urllib.error.URLError as e:
        raise SystemExit(f"Pool unreachable: {e.reason}") from None


if __name__ == "__main__":
    sys.exit(main())
