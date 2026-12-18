"""Automatic Codex reporter: codex-once, install-codex, uninstall-codex, unpair cleanup.

Uses a fake `codex`, fake `systemctl`/`launchctl`, a fake pool server and a
disposable HOME. Nothing touches the real Codex profile or the real scheduler.
"""

import json
import os
import plistlib
import shutil
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import scheduler  # noqa: E402

WEEK = 7 * 24 * 60

FAKE_CODEX = (
    r"""#!PYTHON
import json, os, subprocess, sys, time
mode = os.environ.get("FAKE_CODEX_MODE", "ok")
log = os.environ["FAKE_CODEX_LOG"]
with open(log, "a") as f:
    f.write(json.dumps({"argv": sys.argv[1:]}) + "\n")
if mode == "child":
    kid = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(60)"])
    with open(log + ".kid", "w") as f:
        f.write(str(kid.pid))
    mode = "hang"
now = int(time.time())
for line in sys.stdin:
    msg = json.loads(line)
    with open(log, "a") as f:
        f.write(json.dumps({"in": msg.get("method")}) + "\n")
    if mode == "hang":
        continue
    print("noise not json", flush=True)
    if msg.get("method") == "initialize":
        print(json.dumps({"id": msg["id"], "result": {"userAgent": "fake"}}), flush=True)
    elif msg.get("method") == "account/rateLimits/read":
        if mode == "error":
            print(json.dumps({"id": msg["id"], "error": {"code": -32001,
                  "message": "SECRET-RAW not logged in /home/x/.codex/auth.json"}}), flush=True)
            continue
        print(json.dumps({"method": "account/rateLimits/updated", "params": {}}), flush=True)
        print(json.dumps({"id": msg["id"], "result": {
            "ordinaryUsageAllowed": True, "accountId": "acct-SECRET",
            "rateLimits": {"limitId": "codex", "planType": "plus",
                "primary": {"usedPercent": 10, "windowDurationMins": 300, "resetsAt": now + 3600},
                "secondary": {"usedPercent": 25.5, "windowDurationMins": %d,
                              "resetsAt": now + 86400}}}}), flush=True)
"""
    % WEEK
)

FAKE_TOOL = """#!/bin/sh
printf '%s\\n' "$(basename "$0") $*" >> "$FAKE_SCHED_LOG"
exit "${FAKE_SCHED_EXIT:-0}"
"""


class FakePool(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def reply(self, doc, code=200):
        body = json.dumps(doc).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def status_doc(self):
        st = self.server.state
        return {
            "me": "u",
            "team": {
                "members": 1,
                "pledged": {"codex": 1},
                "with_headroom": {"codex": 1},
            },
            "mine": {
                "codex": {"pledge_bp": st["pledge"], "reading": None, "available_bp": 0}
            },
        }

    def do_GET(self):
        self.server.state["calls"].append(("GET", self.path))
        self.reply(self.status_doc())

    def do_POST(self):
        n = int(self.headers.get("Content-Length") or 0)
        body = json.loads(self.rfile.read(n) or b"{}")
        self.server.state["calls"].append(("POST", self.path, body))
        if self.path == "/api/device/revoke":
            self.reply({"revoked": True})
        else:
            self.reply(self.status_doc())


class Base(unittest.TestCase):
    def setUp(self):
        root = Path(os.environ.get("TMPDIR") or tempfile.gettempdir())
        self.tmp = Path(tempfile.mkdtemp(prefix="codex-rep-", dir=root))
        self.addCleanup(shutil.rmtree, self.tmp, ignore_errors=True)
        self.home = self.tmp / "home"
        self.bin = self.tmp / "bin"
        self.bin.mkdir(parents=True)
        self.home.mkdir()
        self.codex_log = self.tmp / "codex.log"
        self.sched_log = self.tmp / "sched.log"
        codex = self.bin / "codex"
        codex.write_text(FAKE_CODEX.replace("PYTHON", sys.executable, 1))
        codex.chmod(0o755)
        for tool in ("systemctl", "launchctl"):
            (self.bin / tool).write_text(FAKE_TOOL)
            (self.bin / tool).chmod(0o755)

        self.srv = ThreadingHTTPServer(("127.0.0.1", 0), FakePool)
        self.srv.state = {"pledge": 2000, "calls": []}
        threading.Thread(target=self.srv.serve_forever, daemon=True).start()
        self.addCleanup(self.srv.server_close)
        self.addCleanup(self.srv.shutdown)
        cfg = self.home / ".config" / "ai-pool"
        cfg.mkdir(parents=True, mode=0o700)
        (cfg / "config.json").write_text(
            json.dumps(
                {
                    "url": f"http://127.0.0.1:{self.srv.server_address[1]}",
                    "token": "t" * 43,
                }
            )
        )
        (cfg / "config.json").chmod(0o600)

    def env(self, **extra):
        env = {
            "PATH": f"{self.bin}:/usr/bin:/bin",
            "HOME": str(self.home),
            "XDG_CONFIG_HOME": str(self.home / ".config"),
            "TMPDIR": str(self.tmp),
            "FAKE_CODEX_LOG": str(self.codex_log),
            "FAKE_SCHED_LOG": str(self.sched_log),
        }
        env.update(extra)
        return env

    def run_cli(self, *args, timeout=40, **extra):
        return subprocess.run(
            [sys.executable, str(HERE / "reporter.py"), *args],
            env=self.env(**extra),
            capture_output=True,
            text=True,
            timeout=timeout,
        )

    def reports(self):
        return [
            c[2] for c in self.srv.state["calls"] if c[:2] == ("POST", "/api/report")
        ]


class CodexOnceTests(Base):
    def test_reports_weekly_snapshot_only(self):
        r = self.run_cli("codex-once")
        self.assertEqual(r.returncode, 0, r.stderr)
        [rep] = self.reports()
        self.assertEqual(set(rep), {"provider", "remaining", "reset", "blocked"})
        self.assertEqual(rep["provider"], "codex")
        self.assertEqual(rep["remaining"], 7450)
        self.assertGreater(rep["reset"], time.time() + 80000)
        self.assertNotIn("SECRET", r.stdout + r.stderr)
        log = [json.loads(x) for x in self.codex_log.read_text().splitlines()]
        self.assertEqual(log[0]["argv"], ["app-server", "--listen", "stdio://"])
        methods = [x["in"] for x in log if "in" in x]
        self.assertEqual(
            methods, ["initialize", "initialized", "account/rateLimits/read"]
        )

    def test_not_offered_skips_codex_entirely(self):
        self.srv.state["pledge"] = 0
        r = self.run_cli("codex-once", "--quiet")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual((r.stdout, r.stderr), ("", ""))
        self.assertFalse(self.codex_log.exists())
        self.assertEqual(self.reports(), [])

    def test_missing_cli(self):
        (self.bin / "codex").unlink()
        r = self.run_cli("codex-once")
        self.assertEqual(r.returncode, 1)
        self.assertIn("Codex CLI not found", r.stderr)
        self.assertNotIn("Traceback", r.stderr)

    def test_error_hides_raw_message(self):
        r = self.run_cli("codex-once", FAKE_CODEX_MODE="error")
        self.assertEqual(r.returncode, 1)
        self.assertIn("code -32001", r.stderr)
        self.assertNotIn("SECRET", r.stderr)
        self.assertNotIn("auth.json", r.stderr)
        self.assertEqual(self.reports(), [])

    def test_timeout_kills_process_group(self):
        import codex_probe

        env = self.env(FAKE_CODEX_MODE="child")
        old = dict(os.environ)
        os.environ.update(env)
        try:
            t0 = time.monotonic()
            with self.assertRaises(codex_probe.CodexError) as cm:
                codex_probe.read_rate_limits(str(self.bin / "codex"), timeout=1.5)
            self.assertLess(time.monotonic() - t0, 8)
        finally:
            os.environ.clear()
            os.environ.update(old)
        self.assertIn("did not answer", str(cm.exception))
        kid = int(Path(str(self.codex_log) + ".kid").read_text())
        for _ in range(50):
            try:
                os.kill(kid, 0)
            except ProcessLookupError:
                break
            time.sleep(0.05)
        else:
            self.fail("child of codex survived")

    def test_pool_offline(self):
        self.srv.shutdown()
        self.srv.server_close()
        r = self.run_cli("codex-once", "--quiet")
        self.assertEqual(r.returncode, 1)
        self.assertIn("Pool unreachable", r.stderr)
        self.assertFalse(self.codex_log.exists())

    def test_unpaired(self):
        (self.home / ".config" / "ai-pool" / "config.json").unlink()
        r = self.run_cli("codex-once", "--quiet")
        self.assertEqual(r.returncode, 1)
        self.assertIn("Not paired", r.stderr)


class ScheduleTests(Base):
    def unit_dir(self):
        return self.home / ".config" / "systemd" / "user"

    def test_install_linux_captures_path_and_unpair_removes(self):
        if not sys.platform.startswith("linux"):
            self.skipTest("linux scheduler")
        r = self.run_cli("install-codex", AI_POOL_LAUNCHER="/opt/my tools/ai-pool")
        self.assertEqual(r.returncode, 0, r.stderr)
        svc = (self.unit_dir() / "ai-pool-codex.service").read_text()
        timer = (self.unit_dir() / "ai-pool-codex.timer").read_text()
        self.assertIn(f'Environment="PATH={self.bin}:/usr/bin:/bin"', svc)
        self.assertIn(f'Environment="AI_POOL_CODEX={self.bin / "codex"}"', svc)
        self.assertIn('ExecStart="/opt/my tools/ai-pool" "codex-once" "--quiet"', svc)
        self.assertIn("OnUnitActiveSec=120", timer)
        log = self.sched_log.read_text()
        self.assertIn("systemctl --user enable --now ai-pool-codex.timer", log)
        self.assertFalse(self.codex_log.exists())  # installing reads nothing

        r = self.run_cli("unpair")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertFalse((self.unit_dir() / "ai-pool-codex.service").exists())
        self.assertFalse((self.unit_dir() / "ai-pool-codex.timer").exists())
        self.assertIn(
            "systemctl --user disable --now ai-pool-codex.timer",
            self.sched_log.read_text(),
        )

    def test_install_needs_codex_and_pairing(self):
        (self.bin / "codex").unlink()
        r = self.run_cli("install-codex")
        self.assertEqual(r.returncode, 1)
        self.assertIn("Codex CLI not found", r.stderr)
        self.assertFalse(self.unit_dir().exists())

    def test_failed_enable_leaves_nothing(self):
        if not sys.platform.startswith("linux"):
            self.skipTest("linux scheduler")
        r = self.run_cli("install-codex", FAKE_SCHED_EXIT="1")
        self.assertEqual(r.returncode, 1)
        self.assertIn("Could not schedule", r.stderr)
        self.assertEqual(list(self.unit_dir().glob("ai-pool-codex.*")), [])

    def test_uninstall_codex_when_absent(self):
        r = self.run_cli("uninstall-codex")
        self.assertEqual(r.returncode, 0)
        self.assertIn("No Codex schedule", r.stdout)

    def test_systemd_quoting(self):
        self.assertEqual(scheduler._systemd_quote('a"b$c%d\\'), '"a\\"b$$c%%d\\\\"')
        with self.assertRaises(ValueError):
            scheduler._systemd_quote("a\nb")

    def test_macos_launch_agent(self):
        old = dict(os.environ)
        os.environ.update(self.env())
        try:
            msg = scheduler.install(
                ["/x/ai-pool", "codex-once", "--quiet"],
                {"PATH": "/a:/b"},
                plat="darwin",
            )
            [plist] = scheduler.unit_paths("darwin")
            self.assertTrue(str(plist).startswith(str(self.home)))
            doc = plistlib.loads(plist.read_bytes())
            self.assertEqual(
                doc["ProgramArguments"], ["/x/ai-pool", "codex-once", "--quiet"]
            )
            self.assertEqual(doc["StartInterval"], 120)
            self.assertEqual(doc["EnvironmentVariables"], {"PATH": "/a:/b"})
            self.assertIn("LaunchAgent", msg)
            self.assertIn(
                f"launchctl bootstrap gui/{os.getuid()} {plist}",
                self.sched_log.read_text(),
            )
            self.assertTrue(scheduler.uninstall(plat="darwin"))
            self.assertFalse(plist.exists())
            self.assertIn(
                f"launchctl bootout gui/{os.getuid()}/com.ai-pool.codex",
                self.sched_log.read_text(),
            )
        finally:
            os.environ.clear()
            os.environ.update(old)


if __name__ == "__main__":
    unittest.main()
