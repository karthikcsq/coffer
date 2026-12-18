"""End-to-end tests for pooled task execution, distributed workers, fairness,
rate-limit failover, local multi-profile switching, and worker scheduling.
"""

from __future__ import annotations

import json
import os
import shutil
import stat
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path
from unittest import mock

import scheduler
from test_server import ALICE, BOB, HERE, Pool, claude_payload, cli_env, pair


def make_fake_claude(path: Path, body: str) -> Path:
    path.write_text("#!/usr/bin/env python3\n" + body)
    path.chmod(path.stat().st_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)
    return path


def make_fake_codex(path: Path, body: str) -> Path:
    path.write_text("#!/usr/bin/env python3\n" + body)
    path.chmod(path.stat().st_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)
    return path


def git_init(repo: Path, files: dict[str, str]) -> None:
    repo.mkdir(parents=True, exist_ok=True)
    for rel, content in files.items():
        p = repo / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(content)
    subprocess.run(["git", "init", "-q"], cwd=repo, check=True)
    subprocess.run(["git", "config", "user.email", "test@coffer"], cwd=repo, check=True)
    subprocess.run(["git", "config", "user.name", "Tester"], cwd=repo, check=True)
    subprocess.run(["git", "add", "-A"], cwd=repo, check=True)
    subprocess.run(["git", "commit", "-q", "-m", "init"], cwd=repo, check=True)


def cli_run(home: Path, *args: str, cwd: Path | None = None, extra_env: dict | None = None):
    env = cli_env(home)
    if extra_env:
        env.update(extra_env)
    return subprocess.run(
        [sys.executable, "-I", "-B", str(HERE / "reporter.py"), *args],
        cwd=str(cwd or home),
        env=env,
        capture_output=True,
        text=True,
        timeout=30,
    )


class TestRemotePoolExecution(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.tmp)
        self.pool = Pool(self.tmp)
        self.addCleanup(self.pool.close)
        self.alice_home = self.tmp / "alice"
        self.bob_home = self.tmp / "bob"
        self.alice_home.mkdir()
        self.bob_home.mkdir()
        _, _, self.alice_br = self.pool.sign_in(ALICE, "alice")
        _, _, self.bob_br = self.pool.sign_in(BOB, "bob")

    def _pair(self, browser, home: Path, name: str):
        rc, out, err = pair(
            self.pool,
            browser,
            home,
            [
                sys.executable,
                "-I",
                "-B",
                str(HERE / "reporter.py"),
                "pair",
                self.pool.url,
                "--name",
                name,
            ],
        )
        self.assertEqual(rc, 0, out + err)

    def _device_token(self, home: Path) -> str:
        cfg = json.loads((home / ".config/coffer/config.json").read_text())
        return cfg["token"]

    def test_distributed_worker_executes_job_and_applies_patch(self):
        self._pair(self.alice_br, self.alice_home, "alice-box")
        self._pair(self.bob_br, self.bob_home, "bob-box")

        # Alice offers 30% Claude and reports 5% used (9500 remaining -> 2500 available)
        self.assertEqual(
            self.alice_br.post("/api/pledge", {"provider": "claude", "percent": 30})[0],
            200,
        )
        r = subprocess.run(
            [sys.executable, "-I", "-B", str(HERE / "reporter.py"), "report"],
            env=cli_env(self.alice_home),
            input=claude_payload(5),
            capture_output=True,
            text=True,
            timeout=15,
        )
        self.assertEqual(r.returncode, 0, r.stderr)

        # Fake claude executable that modifies hello.txt in its CWD and returns JSON
        fake_claude = make_fake_claude(
            self.tmp / "fake-claude",
            """
import json, pathlib, sys
p = pathlib.Path("hello.txt")
p.write_text("hello from pooled worker\\n")
print(json.dumps({"result": "Edited hello.txt", "session_id": "remote-s1"}))
""",
        )

        # Bob prepares a git repo with hello.txt
        bob_repo = self.tmp / "bob-repo"
        git_init(bob_repo, {"hello.txt": "original\n", ".gitignore": ".coffer/\n"})

        # Start Alice's persistent worker daemon; wait until /api/me shows it online
        w_env = {**cli_env(self.alice_home), "COFFER_CLAUDE": str(fake_claude)}
        worker_proc = subprocess.Popen(
            [
                sys.executable,
                "-I",
                "-B",
                str(HERE / "reporter.py"),
                "worker",
                "--provider",
                "claude",
                "--poll-wait",
                "1",
            ],
            env=w_env,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        try:
            for _ in range(40):
                if self.alice_br.me()["team"]["workers"]["claude"] >= 1:
                    break
                time.sleep(0.1)
            self.assertGreaterEqual(self.alice_br.me()["team"]["workers"]["claude"], 1)

            # Bob runs `coffer run --remote --apply --provider claude --json`
            run_proc = cli_run(
                self.bob_home,
                "run",
                "--remote",
                "--apply",
                "--provider",
                "claude",
                "--json",
                "Update hello.txt",
                cwd=bob_repo,
            )
        finally:
            worker_proc.terminate()
            worker_proc.wait(timeout=10)
            worker_proc.stdout.close()
            worker_proc.stderr.close()
        self.assertEqual(run_proc.returncode, 0, run_proc.stderr)

        res_doc = json.loads(run_proc.stdout)
        self.assertEqual(res_doc["mode"], "remote")
        self.assertEqual(res_doc["status"], "completed")
        self.assertEqual(res_doc["donor"], "alice")
        self.assertEqual(res_doc["borrower"], "bob")
        self.assertEqual(res_doc["stdout"], "Edited hello.txt")
        self.assertTrue(res_doc["applied"])
        self.assertEqual((bob_repo / "hello.txt").read_text(), "hello from pooled worker\n")
        self.assertTrue((bob_repo / ".coffer" / "last.patch").exists())

        me = self.alice_br.me()
        self.assertGreaterEqual(me["team"]["workers"]["claude"], 1)
        self.assertTrue(any(j["id"] == res_doc["id"] for j in me["recent_jobs"]))

    def test_fairness_floor_protection_and_personal_pause(self):
        self._pair(self.alice_br, self.alice_home, "alice-box")
        self._pair(self.bob_br, self.bob_home, "bob-box")
        alice_tok = self._device_token(self.alice_home)
        bob_tok = self._device_token(self.bob_home)

        # Alice: pledge 20%, remaining 90% -> available 1000bp (exhaustion 50%)
        # Bob: pledge 40%, remaining 90% -> available 3000bp (exhaustion 25%)
        self.alice_br.post("/api/pledge", {"provider": "claude", "percent": 20})
        self.bob_br.post("/api/pledge", {"provider": "claude", "percent": 40})
        now = int(time.time())
        for tok in (alice_tok, bob_tok):
            st, _, _ = self.pool.request(
                "POST",
                "/api/report",
                {"provider": "claude", "remaining": 9000, "reset": now + 3600, "blocked": False},
                headers={"Authorization": f"Bearer {tok}"},
            )
            self.assertEqual(st, 200)

        # Bob submits a lease request? Actually let's test Alice acquiring a lease:
        # Both Alice and Bob are candidates; Bob has lower exhaustion (25% < 50%) so Bob is picked.
        st, _, lease = self.pool.request(
            "POST",
            "/api/leases/acquire",
            {"provider": "claude", "reserve_bp": 100},
            headers={"Authorization": f"Bearer {alice_tok}"},
        )
        self.assertEqual(st, 200, lease)
        self.assertEqual(lease["donor"], "bob")

        # Release Bob's lease
        st, _, rel = self.pool.request(
            "POST",
            "/api/leases/release",
            {"lease_id": lease["lease_id"], "status": "settled"},
            headers={"Authorization": f"Bearer {alice_tok}"},
        )
        self.assertEqual(st, 200, rel)

        # Now Bob drains remaining personally (without an active lease, and after lease settled_at wait?
        # Wait: server checks active or settled_at >= now - 30! Let's force Alice personal drain instead
        # since Alice never had a lease!)
        st, _, _ = self.pool.request(
            "POST",
            "/api/report",
            {"provider": "claude", "remaining": 8800, "reset": now + 3600, "blocked": False},
            headers={"Authorization": f"Bearer {alice_tok}"},
        )
        self.assertEqual(st, 200)
        st, _, a_status = self.pool.request(
            "GET", "/api/status", headers={"Authorization": f"Bearer {alice_tok}"}
        )
        self.assertEqual(st, 200)
        self.assertTrue(a_status["mine"]["claude"]["paused"])
        self.assertEqual(a_status["mine"]["claude"]["available_bp"], 0)

        # Drop Bob down to his floor (40% pledge -> floor is 6000)
        st, _, _ = self.pool.request(
            "POST",
            "/api/report",
            {"provider": "claude", "remaining": 6000, "reset": now + 3600, "blocked": False},
            headers={"Authorization": f"Bearer {bob_tok}"},
        )
        self.assertEqual(st, 200)
        # With Alice paused and Bob at floor, lease acquisition fails with 409
        st, _, err = self.pool.request(
            "POST",
            "/api/leases/acquire",
            {"provider": "claude", "reserve_bp": 100},
            headers={"Authorization": f"Bearer {alice_tok}"},
        )
        self.assertEqual(st, 409, err)

    def test_job_guards_round_robin_and_cancel(self):
        self._pair(self.alice_br, self.alice_home, "alice-box")
        self._pair(self.bob_br, self.bob_home, "bob-box")
        alice_tok = self._device_token(self.alice_home)
        bob_tok = self._device_token(self.bob_home)

        # 503 when no worker is online
        st, _, doc = self.pool.request(
            "POST",
            "/api/jobs",
            {"provider": "claude", "prompt": "hi"},
            headers={"Authorization": f"Bearer {bob_tok}"},
        )
        self.assertEqual(st, 503, doc)

        # Alice brings worker online, pledges 20%, but has no reading -> 409
        self.alice_br.post("/api/pledge", {"provider": "claude", "percent": 20})
        st, _, _ = self.pool.request(
            "POST",
            "/api/worker/heartbeat",
            {"providers": ["claude"], "status": "idle"},
            headers={"Authorization": f"Bearer {alice_tok}"},
        )
        self.assertEqual(st, 200)
        st, _, doc = self.pool.request(
            "POST",
            "/api/jobs",
            {"provider": "claude", "prompt": "hi"},
            headers={"Authorization": f"Bearer {bob_tok}"},
        )
        self.assertEqual(st, 409, doc)

        # Report headroom for Alice
        now = int(time.time())
        st, _, _ = self.pool.request(
            "POST",
            "/api/report",
            {"provider": "claude", "remaining": 9500, "reset": now + 3600, "blocked": False},
            headers={"Authorization": f"Bearer {alice_tok}"},
        )
        self.assertEqual(st, 200)

        # Queue j1 (Bob), j2 (Bob), j3 (Alice), j4 (Bob - to cancel)
        j1 = self.pool.request(
            "POST",
            "/api/jobs",
            {"provider": "claude", "prompt": "bob-1"},
            headers={"Authorization": f"Bearer {bob_tok}"},
        )[2]["job_id"]
        j2 = self.pool.request(
            "POST",
            "/api/jobs",
            {"provider": "claude", "prompt": "bob-2"},
            headers={"Authorization": f"Bearer {bob_tok}"},
        )[2]["job_id"]
        j3 = self.pool.request(
            "POST",
            "/api/jobs",
            {"provider": "claude", "prompt": "alice-1"},
            headers={"Authorization": f"Bearer {alice_tok}"},
        )[2]["job_id"]
        j4 = self.pool.request(
            "POST",
            "/api/jobs",
            {"provider": "claude", "prompt": "bob-cancel"},
            headers={"Authorization": f"Bearer {bob_tok}"},
        )[2]["job_id"]

        # Cancel j4 before it is claimed
        st, _, cdoc = self.pool.request(
            "POST",
            f"/api/jobs/{j4}/cancel",
            {},
            headers={"Authorization": f"Bearer {bob_tok}"},
        )
        self.assertEqual(st, 200, cdoc)
        self.assertEqual(cdoc["status"], "cancelled")

        # Claim 1 -> j1 (Bob), complete it so Bob gets last_served updated
        c1 = self.pool.request(
            "POST",
            "/api/worker/claim",
            {"providers": ["claude"], "wait_s": 0},
            headers={"Authorization": f"Bearer {alice_tok}"},
        )[2]["job"]
        self.assertEqual(c1["id"], j1)
        self.pool.request(
            "POST",
            "/api/worker/complete",
            {"job_id": j1, "exit_code": 0, "stdout": "ok"},
            headers={"Authorization": f"Bearer {alice_tok}"},
        )

        # Claim 2 -> j3 (Alice) should beat j2 (Bob) via borrower round-robin!
        c2 = self.pool.request(
            "POST",
            "/api/worker/claim",
            {"providers": ["claude"], "wait_s": 0},
            headers={"Authorization": f"Bearer {alice_tok}"},
        )[2]["job"]
        self.assertEqual(c2["id"], j3)
        self.pool.request(
            "POST",
            "/api/worker/complete",
            {"job_id": j3, "exit_code": 0, "stdout": "ok"},
            headers={"Authorization": f"Bearer {alice_tok}"},
        )

        # Claim 3 -> j2 (Bob)
        c3 = self.pool.request(
            "POST",
            "/api/worker/claim",
            {"providers": ["claude"], "wait_s": 0},
            headers={"Authorization": f"Bearer {alice_tok}"},
        )[2]["job"]
        self.assertEqual(c3["id"], j2)


class TestLocalProfiles(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.tmp)
        self.home = self.tmp / "home"
        self.home.mkdir()
        self.repo = self.tmp / "repo"
        git_init(self.repo, {"app.py": "print('hi')\n"})

    def test_multi_profile_failover_statusline_and_continue(self):
        # Add two claude profiles and one codex profile
        for args in (
            ("profile", "add", "work", "--provider", "claude", "--pledge", "50"),
            ("profile", "add", "backup", "--provider", "claude", "--pledge", "80"),
            ("profile", "add", "codex1", "--provider", "codex", "--pledge", "100"),
        ):
            r = cli_run(self.home, *args)
            self.assertEqual(r.returncode, 0, r.stderr)

        # Update work's pledge and set work as preferred
        self.assertEqual(cli_run(self.home, "profile", "pledge", "work", "90").returncode, 0)
        self.assertEqual(cli_run(self.home, "use", "work").returncode, 0)

        # Statusline updates local profile reading via CLAUDE_CONFIG_DIR auto-match
        work_dir = self.home / ".local/share/coffer/profiles/claude/work"
        sl = subprocess.run(
            [sys.executable, "-I", "-B", str(HERE / "reporter.py"), "statusline"],
            env={**cli_env(self.home), "CLAUDE_CONFIG_DIR": str(work_dir)},
            input=claude_payload(12),
            capture_output=True,
            text=True,
            timeout=15,
        )
        self.assertEqual(sl.returncode, 0, sl.stderr)
        self.assertIn("work 88% left", sl.stdout)

        # Fake claude: work fails with rate limit, backup succeeds and records args
        arg_log = self.tmp / "claude_calls.jsonl"
        fake_claude = make_fake_claude(
            self.tmp / "fake-claude",
            f"""
import json, os, pathlib, sys
cfg = os.environ.get("CLAUDE_CONFIG_DIR", "")
with open({str(arg_log)!r}, "a") as f:
    f.write(json.dumps({{"cfg": cfg, "argv": sys.argv[1:]}}) + "\\n")
if cfg.endswith("/work"):
    sys.stderr.write("You have hit your rate limit for Claude\\n")
    sys.exit(1)
print(json.dumps({{"result": "backup handled: " + sys.argv[2], "session_id": "sess-backup-1"}}))
""",
        )

        # Run without --profile: should pick default 'work', hit rate limit, mark work blocked,
        # and transparently fail over to 'backup'!
        r1 = cli_run(
            self.home,
            "run",
            "--local",
            "--json",
            "Fix bug",
            cwd=self.repo,
            extra_env={"COFFER_CLAUDE": str(fake_claude)},
        )
        self.assertEqual(r1.returncode, 0, r1.stderr)
        d1 = json.loads(r1.stdout)
        self.assertEqual(d1["profile"], "backup")
        self.assertEqual(d1["stdout"], "backup handled: Fix bug")

        # Verify 'work' is now blocked (0 available)
        listing = json.loads(cli_run(self.home, "profiles", "--json").stdout)
        by_name = {p["name"]: p for p in listing["profiles"]}
        self.assertEqual(by_name["work"]["available_bp"], 0)
        self.assertTrue(by_name["work"]["reading"]["blocked"])

        # Continue on same profile -> passes --resume sess-backup-1 --allow-account-switch
        r2 = cli_run(
            self.home,
            "run",
            "--local",
            "-c",
            "--json",
            "Follow up",
            cwd=self.repo,
            extra_env={"COFFER_CLAUDE": str(fake_claude)},
        )
        self.assertEqual(r2.returncode, 0, r2.stderr)
        calls = [json.loads(line) for line in arg_log.read_text().splitlines()]
        last_argv = calls[-1]["argv"]
        self.assertIn("--resume", last_argv)
        self.assertIn("sess-backup-1", last_argv)
        self.assertIn("--allow-account-switch", last_argv)

        # Cross-provider continue onto codex1 injects prior turn context into prompt
        fake_codex = make_fake_codex(
            self.tmp / "fake-codex",
            """
import json, os, sys
prompt = sys.argv[-1]
print(json.dumps({"type": "thread.started", "thread_id": "cx-1"}))
print(json.dumps({"type": "item.completed", "item": {"type": "agent_message", "text": "codex saw: " + prompt}}))
""",
        )
        r3 = cli_run(
            self.home,
            "run",
            "--local",
            "--profile",
            "codex1",
            "-c",
            "--json",
            "Now port to Rust",
            cwd=self.repo,
            extra_env={"COFFER_CODEX": str(fake_codex)},
        )
        self.assertEqual(r3.returncode, 0, r3.stderr)
        d3 = json.loads(r3.stdout)
        self.assertEqual(d3["provider"], "codex")
        self.assertIn("Continuing prior Coffer session from claude (backup)", d3["stdout"])
        self.assertIn("Now port to Rust", d3["stdout"])

        # Remove profile
        self.assertEqual(cli_run(self.home, "profile", "remove", "work").returncode, 0)
        listing2 = json.loads(cli_run(self.home, "profiles", "--json").stdout)
        self.assertNotIn("work", [p["name"] for p in listing2["profiles"]])


class TestWorkerScheduler(unittest.TestCase):
    def test_install_and_uninstall_worker_linux(self):
        tmp = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, tmp)
        with mock.patch.dict(os.environ, {"XDG_CONFIG_HOME": str(tmp / "cfg")}):
            with mock.patch.object(
                scheduler,
                "_run",
                return_value=subprocess.CompletedProcess([], 0, "", ""),
            ):
                msg = scheduler.install_worker(
                    ["/usr/bin/python3", "/opt/coffer/reporter.py", "worker"],
                    {"PATH": "/usr/bin", "COFFER_CLAUDE": "/usr/local/bin/claude"},
                    plat="linux",
                )
            self.assertIn("coffer-worker.service", msg)
            paths = scheduler.worker_unit_paths("linux")
            self.assertEqual(len(paths), 1)
            text = paths[0].read_text()
            self.assertIn("Restart=always", text)
            self.assertIn("COFFER_CLAUDE=/usr/local/bin/claude", text)

            with mock.patch.object(
                scheduler,
                "_run",
                return_value=subprocess.CompletedProcess([], 0, "", ""),
            ):
                self.assertTrue(scheduler.uninstall_worker("linux"))
            self.assertFalse(paths[0].exists())
            self.assertFalse(scheduler.uninstall_worker("linux"))


if __name__ == "__main__":
    unittest.main()
