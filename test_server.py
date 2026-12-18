"""End-to-end tests with a fake GitHub, two allowlisted identities and scratch HOMEs.

Nothing here touches the real HOME, real GitHub or systemd.
"""

import base64
import hashlib
import http.client
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import threading
import time
import unittest
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

HERE = Path(__file__).resolve().parent
ALICE, BOB, MALLORY = 101, 202, 303
SECRET = "test-client-secret"


class FakeGitHub(BaseHTTPRequestHandler):
    """Issues one code per identity; checks client secret and PKCE verifier."""

    codes: dict = {}  # code -> (github_id, login, challenge)
    tokens: dict = {}
    secret = SECRET

    def log_message(self, *a):
        pass

    def reply(self, doc, status=200):
        body = json.dumps(doc).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_POST(self):
        form = urllib.parse.parse_qs(
            self.rfile.read(int(self.headers["Content-Length"])).decode()
        )
        code = form["code"][0]
        entry = self.codes.pop(code, None)
        verifier = form.get("code_verifier", [""])[0]
        challenge = (
            base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest())
            .rstrip(b"=")
            .decode()
        )
        if (
            not entry
            or form["client_secret"][0] != self.secret
            or challenge != entry[2]
        ):
            self.reply({"error": "bad_verification_code"})
            return
        token = "gho_" + code
        self.tokens[token] = entry[:2]
        self.reply({"access_token": token, "token_type": "bearer"})

    def do_GET(self):
        user = self.tokens.get(self.headers.get("Authorization", "")[7:])
        if self.path != "/user" or not user:
            self.reply({"message": "Bad credentials"}, 401)
            return
        self.reply({"id": user[0], "login": user[1]})


def free_port():
    import socket

    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def claude_payload(used, now=None):
    now = int(now or time.time())
    return json.dumps(
        {
            "session_id": "secret-session",
            "transcript_path": "/home/x/secret.jsonl",
            "model": {"id": "claude-opus"},
            "rate_limits": {
                "five_hour": {"used_percentage": 3, "resets_at": now + 3600},
                "seven_day": {"used_percentage": used, "resets_at": now + 86400},
            },
        }
    )


class Pool:
    """A running server process plus a fake GitHub, all disposable."""

    def __init__(
        self,
        tmp: Path,
        env_file: Path | None = None,
        server_py: Path = HERE / "server.py",
        env_extra: dict | None = None,
        db: Path | None = None,
        gh_handler=FakeGitHub,
    ):
        self.gh = ThreadingHTTPServer(("127.0.0.1", 0), gh_handler)
        threading.Thread(target=self.gh.serve_forever, daemon=True).start()
        gh = f"http://127.0.0.1:{self.gh.server_address[1]}"
        self.port = free_port()
        self.url = f"http://127.0.0.1:{self.port}"
        env = {
            "PATH": os.environ["PATH"],
            "TMPDIR": tempfile.gettempdir(),
            "HOME": str(tmp / "server-home"),
        }
        if env_file:
            for line in env_file.read_text().splitlines():
                k, v = line.split("=", 1)
                env[k] = v
        elif env_extra:
            pass
        else:
            env.update(
                COFFER_GITHUB_CLIENT_ID="cid",
                COFFER_GITHUB_CLIENT_SECRET=SECRET,
                COFFER_ALLOWED_GITHUB_IDS=f"{ALICE},{BOB}",
            )
        env.update(
            COFFER_PUBLIC_URL=self.url,
            COFFER_LISTEN=f"127.0.0.1:{self.port}",
            COFFER_DB=str(db or tmp / "pool.db"),
            COFFER_GITHUB_OAUTH_BASE=gh,
            COFFER_GITHUB_API_BASE=gh,
        )
        env.update(env_extra or {})
        self.gh_url = gh
        self.log = open(tmp / "server.log", "w+")  # noqa: SIM115 - held until close()
        self.proc = subprocess.Popen(
            [sys.executable, "-I", "-B", str(server_py)],
            env=env,
            stdout=self.log,
            stderr=self.log,
        )
        for _ in range(100):
            try:
                self.request("GET", "/healthz")
                break
            except OSError:
                time.sleep(0.05)

    def close(self):
        self.proc.terminate()
        self.proc.wait()
        self.gh.shutdown()
        self.gh.server_close()
        self.log.close()

    def request(self, method, path, body=None, headers=None):
        c = http.client.HTTPConnection("127.0.0.1", self.port, timeout=5)
        h = dict(headers or {})
        data = None
        if body is not None:
            data = json.dumps(body).encode()
            h["Content-Type"] = "application/json"
        c.request(method, path, data, h)
        r = c.getresponse()
        raw = r.read()
        c.close()
        try:
            doc = json.loads(raw)
        except ValueError:
            doc = raw.decode()
        return r.status, r.headers, doc

    def sign_in(self, gid, login):
        status, headers, _ = self.request("GET", "/login")
        assert status == 303
        location = headers["Location"]
        q = urllib.parse.parse_qs(urllib.parse.urlsplit(location).query)
        state_cookie = re.search(
            r"__Host-coffer_state=([^;]+)", headers["Set-Cookie"]
        ).group(1)
        code = f"code-{login}-{time.monotonic_ns()}"
        FakeGitHub.codes[code] = (gid, login, q["code_challenge"][0])
        path = f"/oauth/callback?code={code}&state={q['state'][0]}"
        status, headers, doc = self.request(
            "GET", path, headers={"Cookie": f"__Host-coffer_state={state_cookie}"}
        )
        if status != 303:
            return status, doc, None
        cookies = headers.get_all("Set-Cookie")
        session = next(
            c for c in cookies if c.startswith("__Host-coffer_session=")
        ).split(";")[0]
        return status, doc, Browser(self, session)


class Browser:
    def __init__(self, pool, cookie):
        self.pool, self.cookie = pool, cookie
        self.csrf = self.me()["csrf"]

    def me(self):
        return self.pool.request("GET", "/api/me", headers={"Cookie": self.cookie})[2]

    def post(self, path, body, origin=None, csrf=None):
        headers = {
            "Cookie": self.cookie,
            "Origin": origin or self.pool.url,
            "X-CSRF-Token": csrf or self.csrf,
        }
        status, _, doc = self.pool.request("POST", path, body, headers)
        return status, doc


def cli_env(home: Path):
    return {
        "PATH": os.environ["PATH"],
        "TMPDIR": tempfile.gettempdir(),
        "HOME": str(home),
        "COFFER_NO_BROWSER": "1",
        "XDG_CONFIG_HOME": str(home / ".config"),
        "XDG_DATA_HOME": str(home / ".local/share"),
    }


def pair(pool, browser, home, command):
    """Run a pairing command and approve its code from the signed-in browser."""
    proc = subprocess.Popen(
        command,
        env=cli_env(home),
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    code = None
    for line in proc.stdout:
        m = re.search(r"enter code ([A-Z0-9]{4}-[A-Z0-9]{4})", line)
        if m:
            code = m.group(1)
            break
    assert code, proc.stderr.read()
    status, doc = browser.post("/api/pair/approve", {"code": code})
    assert status == 200, doc
    out, err = proc.communicate(timeout=20)
    return proc.returncode, line + out, err


class ServerTest(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.tmp)
        self.pool = Pool(self.tmp)
        self.addCleanup(self.pool.close)

    def cli(self, home, *args, stdin=""):
        return subprocess.run(
            [sys.executable, "-I", "-B", str(HERE / "reporter.py"), *args],
            env=cli_env(home),
            input=stdin,
            capture_output=True,
            text=True,
            timeout=20,
        )

    def test_two_identities_pledge_pair_report_revoke(self):
        pool = self.pool
        _, _, alice = pool.sign_in(ALICE, "alice")
        _, _, bob = pool.sign_in(BOB, "bob")
        self.assertEqual(alice.me()["me"], "alice")
        self.assertEqual(bob.me()["me"], "bob")

        self.assertEqual(
            alice.post("/api/pledge", {"provider": "claude", "percent": 20})[0], 200
        )
        self.assertEqual(
            bob.post("/api/pledge", {"provider": "claude", "percent": 10})[0], 200
        )
        a, b = alice.me(), bob.me()
        self.assertEqual(a["mine"]["claude"]["pledge_bp"], 2000)
        self.assertEqual(b["mine"]["claude"]["pledge_bp"], 1000)
        self.assertEqual(a["team"]["pledged"]["claude"], 2)
        self.assertEqual(a["team"]["members"], 2)

        home = self.tmp / "alice-home"
        code, out, err = pair(
            pool,
            alice,
            home,
            [
                sys.executable,
                "-I",
                "-B",
                str(HERE / "reporter.py"),
                "pair",
                pool.url,
                "--name",
                "alice-mac",
            ],
        )
        self.assertEqual(code, 0, err)
        cfg = home / ".config/coffer/config.json"
        self.assertEqual(cfg.stat().st_mode & 0o777, 0o600)
        self.assertEqual(alice.me()["devices"][0]["name"], "alice-mac")
        self.assertEqual(bob.me()["devices"], [])

        r = self.cli(
            home, "report", stdin=claude_payload(14)
        )  # 86% left, 20% offered -> 6%
        self.assertEqual(r.returncode, 0, r.stderr)
        status = json.loads(self.cli(home, "status", "--json").stdout)
        self.assertEqual(status["mine"]["claude"]["available_bp"], 600)
        self.assertEqual(status["team"]["with_headroom"]["claude"], 1)
        self.assertNotIn("devices", status)
        self.assertEqual(bob.me()["mine"]["claude"]["reading"], None)
        self.assertEqual(bob.me()["team"]["with_headroom"]["claude"], 1)

        # Codex app-server response through stdin.
        codex = json.dumps(
            {
                "id": 1,
                "result": {
                    "rateLimits": {
                        "primary": {
                            "usedPercent": 50,
                            "windowDurationMins": 10080,
                            "resetsAt": int(time.time()) + 9000,
                        }
                    }
                },
            }
        )
        alice.post("/api/pledge", {"provider": "codex", "percent": 60})
        self.assertEqual(self.cli(home, "report", "--quiet", stdin=codex).returncode, 0)
        self.assertEqual(alice.me()["mine"]["codex"]["available_bp"], 1000)

        # Revoke from the browser; the CLI token stops working at once.
        dev = alice.me()["devices"][0]["id"]
        self.assertEqual(
            bob.post("/api/devices/revoke", {"id": dev})[0], 200
        )  # not bob's: no effect
        self.assertEqual(self.cli(home, "status").returncode, 0)
        alice.post("/api/devices/revoke", {"id": dev})
        r = self.cli(home, "status")
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("revoked", r.stderr)

        # Logout ends the session.
        self.assertEqual(alice.post("/logout", {})[0], 200)
        self.assertEqual(alice.me(), {"signed_in": False, "auth": "github"})

        log = (self.tmp / "server.log").read_text()
        self.assertIn("GET /oauth/callback 303", log)
        for secret in [
            json.loads(cfg.read_text())["token"],
            alice.cookie.split("=", 1)[1],
            "code-alice",
            "gho_",
        ]:
            self.assertNotIn(secret, log)

    def test_identity_checks(self):
        pool = self.pool
        status, doc, _ = pool.sign_in(MALLORY, "mallory")
        self.assertEqual(status, 403)
        self.assertIn("allowlist", doc["error"])

        # State must match the cookie and is single use.
        _, headers, _ = pool.request("GET", "/login")
        q = urllib.parse.parse_qs(urllib.parse.urlsplit(headers["Location"]).query)
        FakeGitHub.codes["c1"] = (ALICE, "alice", q["code_challenge"][0])
        bad = pool.request(
            "GET",
            f"/oauth/callback?code=c1&state={q['state'][0]}",
            headers={"Cookie": "__Host-coffer_state=other"},
        )
        self.assertEqual(bad[0], 400)
        good_cookie = {"Cookie": f"__Host-coffer_state={q['state'][0]}"}
        self.assertEqual(
            pool.request(
                "GET",
                f"/oauth/callback?code=c1&state={q['state'][0]}",
                headers=good_cookie,
            )[0],
            303,
        )
        FakeGitHub.codes["c2"] = (ALICE, "alice", q["code_challenge"][0])
        self.assertEqual(
            pool.request(
                "GET",
                f"/oauth/callback?code=c2&state={q['state'][0]}",
                headers=good_cookie,
            )[0],
            400,
        )

        _, _, alice = pool.sign_in(ALICE, "alice")
        self.assertEqual(
            alice.post(
                "/api/pledge",
                {"provider": "claude", "percent": 5},
                origin="https://evil.example",
            )[0],
            403,
        )
        self.assertEqual(
            alice.post(
                "/api/pledge", {"provider": "claude", "percent": 5}, csrf="wrong"
            )[0],
            403,
        )
        self.assertEqual(
            pool.request("POST", "/api/pledge", {"provider": "claude", "percent": 5})[
                0
            ],
            401,
        )
        self.assertEqual(
            alice.post("/api/pledge", {"provider": "claude", "percent": 101})[0], 400
        )
        self.assertEqual(
            pool.request(
                "GET", "/api/status", headers={"Authorization": "Bearer nope"}
            )[0],
            401,
        )

        # Wrong pairing codes lock after five tries.
        for _ in range(5):
            self.assertEqual(
                alice.post("/api/pair/approve", {"code": "BBBB-BBBB"})[0], 404
            )
        self.assertEqual(alice.post("/api/pair/approve", {"code": "BBBB-BBBB"})[0], 429)

        status, headers, _ = pool.request("GET", "/")
        self.assertIn("default-src 'self'", headers["Content-Security-Policy"])
        self.assertEqual(headers["X-Frame-Options"], "DENY")

    def test_report_accepts_only_normalized_fields(self):
        _, _, bob = self.pool.sign_in(BOB, "bob")
        home = self.tmp / "bob-home"
        code, _, err = pair(
            self.pool,
            bob,
            home,
            [
                sys.executable,
                "-I",
                "-B",
                str(HERE / "reporter.py"),
                "pair",
                self.pool.url,
            ],
        )
        self.assertEqual(code, 0, err)
        token = json.loads((home / ".config/coffer/config.json").read_text())["token"]
        auth = {"Authorization": "Bearer " + token}
        reading = {
            "provider": "claude",
            "remaining": 5000,
            "reset": int(time.time()) + 999,
            "blocked": False,
        }
        self.assertEqual(
            self.pool.request("POST", "/api/report", reading, auth)[0], 200
        )
        bob.post("/api/pledge", {"provider": "claude", "percent": 50})
        self.assertIsNone(bob.me()["mine"]["claude"]["reading"])
        self.pool.request("POST", "/api/report", reading, auth)
        self.pool.request("POST", "/api/report", dict(reading, remaining=9800), auth)
        self.assertEqual(bob.me()["mine"]["claude"]["reading"]["remaining_bp"], 5000)
        leaky = dict(reading, session_id="x")
        self.assertEqual(self.pool.request("POST", "/api/report", leaky, auth)[0], 400)
        # A device token cannot drive browser-only actions.
        self.assertEqual(
            self.pool.request(
                "POST", "/api/pledge", {"provider": "claude", "percent": 9}, auth
            )[0],
            401,
        )

    def test_statusline_never_overwrites(self):
        home = self.tmp / "carol-home"
        settings = home / ".claude/settings.json"
        settings.parent.mkdir(parents=True)
        settings.write_text(
            json.dumps(
                {"statusLine": {"type": "command", "command": "my-line"}, "x": 1}
            )
        )
        r = self.cli(home, "install-statusline")
        self.assertEqual(r.returncode, 1)
        self.assertIn("statusline --then my-line", r.stdout)
        self.assertEqual(
            json.loads(settings.read_text())["statusLine"]["command"], "my-line"
        )

        settings.write_text(json.dumps({"x": 1}))
        self.assertEqual(self.cli(home, "install-statusline").returncode, 0)
        doc = json.loads(settings.read_text())
        self.assertEqual(doc["x"], 1)
        self.assertTrue(doc["statusLine"]["command"].endswith("statusline"))

        # Unpaired, the hook still prints and the wrapped command's output passes through.
        r = self.cli(
            home,
            "statusline",
            "--then",
            "cat >/dev/null; echo mine",
            stdin=claude_payload(10),
        )
        self.assertEqual((r.returncode, r.stdout), (0, "mine\n"))


class SetupFlowTest(unittest.TestCase):
    """The standalone setup.sh: server into a scratch root, client into a scratch HOME."""

    def test_bundle_is_current(self):
        sys.path.insert(0, str(HERE))
        import bundle

        self.assertEqual((HERE / "setup.sh").read_text(), bundle.bundle())

    def test_disposable_install_and_pair(self):
        tmp = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, tmp)
        script = tmp / "dl/setup.sh"  # copied alone: no checkout needed
        script.parent.mkdir()
        shutil.copy(HERE / "setup.sh", script)
        root = tmp / "root"
        env = {
            "PATH": os.environ["PATH"],
            "TMPDIR": tempfile.gettempdir(),
            "HOME": str(tmp / "admin"),
            "COFFER_ROOT": str(root),
            "COFFER_NO_SYSTEMD": "1",
            "COFFER_GITHUB_CLIENT_SECRET": SECRET,
        }
        args = [
            "bash",
            str(script),
            "server",
            "--url",
            "https://pool.example.com",
            "--github-client-id",
            "cid",
            "--allow",
            f"{ALICE},{BOB}",
        ]
        r = subprocess.run(
            args, env=env, capture_output=True, text=True, stdin=subprocess.DEVNULL
        )
        self.assertEqual(r.returncode, 0, r.stderr)
        env_file = root / "etc/coffer/server.env"
        self.assertEqual(env_file.stat().st_mode & 0o777, 0o640)
        self.assertNotIn(SECRET, r.stdout + r.stderr)
        # Rerun without the secret keeps it and updates the allowlist.
        env.pop("COFFER_GITHUB_CLIENT_SECRET")
        args[-1] = f"{ALICE},{BOB},404"
        r = subprocess.run(
            args, env=env, capture_output=True, text=True, stdin=subprocess.DEVNULL
        )
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn(f"COFFER_GITHUB_CLIENT_SECRET={SECRET}\n", env_file.read_text())
        self.assertIn("ALLOWED_GITHUB_IDS=101,202,404", env_file.read_text())
        bad = subprocess.run(
            [
                "bash",
                str(script),
                "server",
                "--url",
                "http://x",
                "--github-client-id",
                "c",
                "--allow",
                "1",
            ],
            env=env,
            capture_output=True,
            text=True,
        )
        self.assertNotEqual(bad.returncode, 0)

        pool = Pool(tmp, env_file, root / "opt/coffer/server.py")
        self.addCleanup(pool.close)
        _, _, alice = pool.sign_in(ALICE, "alice")
        alice.post("/api/pledge", {"provider": "claude", "percent": 25})
        home = tmp / "alice"
        home.mkdir()
        from unittest.mock import patch

        # Exercise both flags from the standalone file without touching the host scheduler.
        for name in ("codex", "systemctl", "launchctl"):
            stub = tmp / name
            stub.write_text("#!/bin/sh\nexit 0\n")
            stub.chmod(0o755)
        with patch.dict(os.environ, PATH=f"{tmp}:{os.environ['PATH']}"):
            code, out, err = pair(
                pool,
                alice,
                home,
                ["bash", str(script), "client", pool.url, "--codex", "--statusline"],
            )
        self.assertEqual(code, 0, err)
        self.assertIn("Installed", out)
        scheduled = (
            "Library/LaunchAgents/com.coffer.codex.plist"
            if sys.platform == "darwin"
            else ".config/systemd/user/coffer-codex.timer"
        )
        self.assertTrue((home / scheduled).is_file())
        launcher = home / ".local/bin/coffer"
        self.assertTrue(launcher.is_file())
        settings = json.loads((home / ".claude/settings.json").read_text())
        self.assertEqual(settings["statusLine"]["command"], f"{launcher} statusline")
        r = subprocess.run(
            [str(launcher), "statusline"],
            env=cli_env(home),
            input=claude_payload(10),
            capture_output=True,
            text=True,
            timeout=10,
        )
        self.assertEqual(r.stdout, "coffer: 1/1 ready\n", r.stderr)
        self.assertEqual(alice.me()["mine"]["claude"]["reading"]["remaining_bp"], 9000)


if __name__ == "__main__":
    unittest.main()
