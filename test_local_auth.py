"""Local invite-only accounts: installer bootstrap, invites, resets, disable, isolation.

Runs setup.sh --local into a scratch root and the installed server as a subprocess.
Nothing touches the real HOME, GitHub or systemd.
"""

import http.client
import json
import os
import re
import shutil
import sqlite3
import subprocess
import sys
import tempfile
import threading
import unittest
import urllib.parse
from pathlib import Path

from test_server import HERE, Browser, Pool, claude_payload, cli_env, pair

sys.path.insert(0, str(HERE))
import server  # noqa: E402

FAST = {"AI_POOL_SCRYPT_N": "16384"}  # tests only; production uses 2**17
ADMIN_PW = "correct horse battery"


def install(tmp: Path, *extra):
    script = tmp / "dl/setup.sh"
    if not script.exists():
        script.parent.mkdir()
        shutil.copy(HERE / "setup.sh", script)
    env = {
        "PATH": os.environ["PATH"],
        "TMPDIR": tempfile.gettempdir(),
        "HOME": str(tmp / "admin"),
        "AI_POOL_ROOT": str(tmp / "root"),
        "AI_POOL_NO_SYSTEMD": "1",
    }
    args = [
        "bash",
        str(script),
        "server",
        "--local",
        "--url",
        "https://pool.example.com",
    ]
    return subprocess.run(
        args + list(extra),
        env=env,
        capture_output=True,
        text=True,
        stdin=subprocess.DEVNULL,
    )


def setup_code(out: str):
    m = re.search(r"^    (\S+)$", out, re.M)
    return m.group(1) if m else None


class LocalAuthTest(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.tmp)
        r = install(self.tmp)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.code = setup_code(r.stdout)
        self.assertTrue(self.code, r.stdout)
        self.state = self.tmp / "root/var/lib/ai-pool-server"
        env_file = self.tmp / "root/etc/ai-pool-server/server.env"
        self.assertIn("AI_POOL_AUTH=local\n", env_file.read_text())
        self.assertNotIn("GITHUB", env_file.read_text())
        self.pool = Pool(
            self.tmp,
            env_file,
            self.tmp / "root/opt/ai-pool-server/server.py",
            db=self.state / "local.db",
            env_extra=FAST,
        )
        self.addCleanup(self.pool.close)

    def raw(self, method, path, body=b"", headers=None):
        c = http.client.HTTPConnection("127.0.0.1", self.pool.port, timeout=10)
        c.request(method, path, body, headers or {})
        r = c.getresponse()
        data = r.read().decode()
        c.close()
        return r.status, r.headers, data

    def setup_form(
        self, code, username="root", password=ADMIN_PW, confirm=None, origin=None
    ):
        body = urllib.parse.urlencode(
            {
                "code": code,
                "username": username,
                "password": password,
                "confirm": password if confirm is None else confirm,
            }
        ).encode()
        return self.raw(
            "POST",
            "/setup",
            body,
            {
                "Content-Type": "application/x-www-form-urlencoded",
                "Origin": origin or self.pool.url,
            },
        )

    def post(self, path, body, origin=None):
        return self.pool.request(
            "POST", path, body, {"Origin": origin or self.pool.url}
        )

    def login(self, username, password):
        status, headers, doc = self.post(
            "/api/local/login", {"username": username, "password": password}
        )
        if status != 200:
            return status, doc
        cookie = headers["Set-Cookie"].split(";")[0]
        self.assertIn("Secure; HttpOnly; SameSite=Lax", headers["Set-Cookie"])
        return status, Browser(self.pool, cookie)

    def bootstrap(self):
        status, headers, _ = self.setup_form(self.code)
        self.assertEqual(status, 303)
        return Browser(self.pool, headers["Set-Cookie"].split(";")[0])

    def invite(self, admin):
        status, doc = admin.post("/api/admin/invite", {})
        self.assertEqual(status, 200, doc)
        base, token = doc["url"].split("#", 1)
        self.assertEqual(base, self.pool.url + "/join")
        return token

    def join(self, token, username, password="bob password 1"):
        status, _, doc = self.post(
            "/api/local/join",
            {"token": token, "username": username, "password": password},
        )
        return status, doc

    def test_bootstrap_is_one_time_and_rerun_safe(self):
        pool = self.pool
        self.assertEqual(
            pool.request("GET", "/api/me")[2],
            {"signed_in": False, "setup_pending": True, "auth": "local"},
        )
        self.assertEqual(pool.request("GET", "/login")[0], 404)
        self.assertEqual(pool.request("GET", "/oauth/callback?code=x&state=y")[0], 404)
        self.assertEqual(
            pool.request("GET", "/setup")[1]["Referrer-Policy"], "same-origin"
        )
        # A rerun before setup replaces the code; the old one stops working.
        r = install(self.tmp)
        new = setup_code(r.stdout)
        self.assertNotEqual(new, self.code)
        self.assertEqual(self.setup_form(self.code)[0], 403)
        self.assertEqual(self.setup_form(new, origin="https://evil.example")[0], 403)
        # Bad input does not burn the code.
        self.assertEqual(self.setup_form(new, password="short")[0], 400)
        self.assertEqual(self.setup_form(new, confirm=ADMIN_PW + "x")[0], 400)
        status, headers, _ = self.setup_form(new)
        self.assertEqual(status, 303)
        admin = Browser(pool, headers["Set-Cookie"].split(";")[0])
        me = admin.me()
        self.assertEqual((me["me"], me["auth"]), ("root", "local"))
        self.assertEqual(
            me["admin"]["users"],
            [{"username": "root", "admin": True, "disabled": False}],
        )
        self.assertEqual(self.setup_form(new)[0], 409)
        self.assertFalse((self.state / "bootstrap.json").exists())

        r = install(self.tmp)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("Admin account exists", r.stdout)
        self.assertIsNone(setup_code(r.stdout))
        self.assertFalse((self.state / "bootstrap.json").exists())
        self.assertNotEqual(install(self.tmp, "--org", "acme").returncode, 0)
        # No open signup.
        self.assertEqual(self.join("A" * 43, "eve")[0], 410)
        self.assertEqual(
            self.post("/api/local/reset", {"token": "x", "password": "p" * 12})[0], 410
        )

    def test_invite_reset_disable_with_reporter(self):
        pool = self.pool
        admin = self.bootstrap()
        token = self.invite(admin)
        self.assertEqual(self.join(token, "Bob!")[0], 400)  # invite survives bad input
        self.assertEqual(self.join(token, "root")[0], 409)
        self.assertEqual(self.join(token, "bob", "short")[0], 400)
        self.assertEqual(
            self.post(
                "/api/local/join",
                {"token": token, "username": "bob", "password": "x" * 12},
                origin="https://evil.example",
            )[0],
            403,
        )
        self.assertEqual(self.join(token, "Bob")[0], 200)
        self.assertEqual(self.join(token, "bob2")[0], 410)

        # Concurrent redemption of one invite admits exactly one account.
        token = self.invite(admin)
        results = []
        threads = [
            threading.Thread(
                target=lambda n=n: results.append(self.join(token, f"racer{n}")[0])
            )
            for n in range(4)
        ]
        for t in threads:
            t.start()
        for t in threads:
            t.join()
        self.assertEqual(sorted(results), [200, 410, 410, 410])

        revoked = self.invite(admin)
        inv = admin.me()["admin"]["invites"]
        self.assertEqual(len(inv), 1)
        self.assertEqual(
            admin.post("/api/admin/invite/revoke", {"id": inv[0]["id"]})[0], 200
        )
        self.assertEqual(self.join(revoked, "late")[0], 410)

        self.assertEqual(self.login("bob", "wrong password!")[0], 401)
        self.assertEqual(self.login("nobody", "wrong password!")[0], 401)
        status, bob = self.login("BOB", "bob password 1")
        self.assertEqual(status, 200)
        self.assertNotIn("admin", bob.me())
        for path, body in (
            ("/api/admin/invite", {}),
            ("/api/admin/user", {"username": "root", "action": "disable"}),
        ):
            self.assertEqual(bob.post(path, body)[0], 403)
        self.assertEqual(
            bob.post("/api/pledge", {"provider": "claude", "percent": 20})[0], 200
        )

        home = self.tmp / "bob-home"
        code, _, err = pair(
            pool,
            bob,
            home,
            [
                sys.executable,
                "-I",
                "-B",
                str(HERE / "reporter.py"),
                "pair",
                pool.url,
                "--name",
                "bob-mac",
            ],
        )
        self.assertEqual(code, 0, err)
        cli = [sys.executable, "-I", "-B", str(HERE / "reporter.py")]
        r = subprocess.run(
            cli + ["report"],
            env=cli_env(home),
            input=claude_payload(14),
            capture_output=True,
            text=True,
            timeout=20,
        )
        self.assertEqual(r.returncode, 0, r.stderr)
        status = json.loads(
            subprocess.run(
                cli + ["status", "--json"],
                env=cli_env(home),
                capture_output=True,
                text=True,
                timeout=20,
            ).stdout
        )
        self.assertEqual(status["mine"]["claude"]["available_bp"], 600)
        self.assertEqual(status["team"]["members"], 3)  # root, bob, one racer

        # Reset: link works once, then kills sessions and devices; old password stops working.
        status, doc = admin.post(
            "/api/admin/user", {"username": "bob", "action": "reset"}
        )
        self.assertEqual(status, 200, doc)
        reset_url, reset_token = doc["url"].split("#", 1)
        self.assertTrue(reset_url.endswith("/reset"))
        self.assertTrue(bob.me()["signed_in"])  # issuing alone changes nothing
        ok = self.post(
            "/api/local/reset", {"token": reset_token, "password": "bob password 2"}
        )
        self.assertEqual(ok[0], 200)
        self.assertEqual(
            self.post(
                "/api/local/reset", {"token": reset_token, "password": "bob password 3"}
            )[0],
            410,
        )
        self.assertFalse(bob.me()["signed_in"])
        r = subprocess.run(
            cli + ["status"],
            env=cli_env(home),
            capture_output=True,
            text=True,
            timeout=20,
        )
        self.assertNotEqual(r.returncode, 0)
        self.assertEqual(self.login("bob", "bob password 1")[0], 401)
        status, bob = self.login("bob", "bob password 2")
        self.assertEqual(status, 200)

        # Disable ends access at once; enable restores sign-in only.
        self.assertEqual(
            admin.post("/api/admin/user", {"username": "root", "action": "disable"})[0],
            400,
        )
        self.assertEqual(
            admin.post("/api/admin/user", {"username": "bob", "action": "disable"})[0],
            200,
        )
        self.assertFalse(bob.me()["signed_in"])
        self.assertEqual(self.login("bob", "bob password 2")[0], 401)
        self.assertEqual(
            admin.post("/api/admin/user", {"username": "bob", "action": "reset"})[0],
            409,
        )
        self.assertEqual(admin.me()["team"]["members"], 2)
        self.assertEqual(
            admin.post("/api/admin/user", {"username": "bob", "action": "enable"})[0],
            200,
        )
        self.assertEqual(self.login("bob", "bob password 2")[0], 200)

        # Throttle: five failures lock the username, even for the right password.
        for _ in range(5):
            self.assertEqual(self.login("racer0", "not the password")[0], 401)
        self.assertEqual(self.login("racer0", "bob password 1")[0], 429)

        # Nothing secret in logs or at rest.
        log = (self.tmp / "server.log").read_text()
        self.assertIn("POST /api/local/join 200", log)
        db = sqlite3.connect(self.state / "local.db")
        dump = "\n".join(db.iterdump())
        for secret in (
            token,
            reset_token,
            revoked,
            self.code,
            "bob password",
            ADMIN_PW,
            bob.cookie.split("=", 1)[1],
        ):
            self.assertNotIn(secret, log)
            self.assertNotIn(secret, dump)
        hashes = [h for (h,) in db.execute("SELECT pw_hash FROM accounts")]
        self.assertTrue(all(h.startswith("scrypt$16384$8$1$") for h in hashes))
        self.assertEqual(
            len({h.split("$")[4] for h in hashes}), len(hashes)
        )  # unique salts

        status, headers, page = self.raw("GET", "/join")
        self.assertEqual(status, 200)
        self.assertIn("default-src 'self'", headers["Content-Security-Policy"])
        self.assertIn('src="/join.js"', page)


class LocalUnitTest(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.tmp)

    def config(self, **extra):
        env = {
            "AI_POOL_PUBLIC_URL": "http://127.0.0.1:1",
            "AI_POOL_AUTH": "local",
            "AI_POOL_DB": str(self.tmp / "local.db"),
            **FAST,
            **extra,
        }
        return server.Config(env)

    def test_links_expire(self):
        clock = [1_000_000.0]
        cfg = self.config()
        app = server.App(cfg, server.Store(cfg.db, "local"), clock=lambda: clock[0])
        pw = server.hash_password(ADMIN_PW, cfg.scrypt_n)
        uid = app.s.tx(lambda db: app.create_account(db, "root", pw, True))
        token = app.admin_invite()["url"].split("#")[1]
        reset = app.admin_user(
            {"user_id": -1}, {"username": "root", "action": "reset"}
        )["url"].split("#")[1]
        clock[0] += server.INVITE_TTL + 1
        for kind, tok in (("invite", token), ("reset", reset)):
            with self.assertRaises(server.HTTPError) as e:
                app.redeem(
                    kind, {"token": tok, "username": "late", "password": "p" * 12}
                )
            self.assertEqual(e.exception.status, 410)
        self.assertEqual(app.admin_view()["invites"], [])
        self.assertTrue(uid)

    def test_isolation_and_hash_parameters(self):
        with self.assertRaises(SystemExit):
            self.config(AI_POOL_GITHUB_ORG="acme")
        with self.assertRaises(SystemExit):
            self.config(AI_POOL_SCRYPT_N="1024")
        cfg = self.config()
        server.Store(cfg.db, "local")
        with self.assertRaises(SystemExit):
            server.Store(cfg.db, "github")
        github_db = self.tmp / "pool.db"
        server.Store(str(github_db))
        with self.assertRaises(SystemExit):
            server.Store(str(github_db), "local")
        self.assertTrue(
            server.Config(
                {"AI_POOL_PUBLIC_URL": "https://x.example", "AI_POOL_AUTH": "local"}
            ).db.endswith("/local.db")
        )
        h = server.hash_password(ADMIN_PW, 2**17)  # OWASP default
        self.assertTrue(h.startswith("scrypt$131072$8$1$"))
        self.assertTrue(server.check_password(ADMIN_PW, h))
        self.assertFalse(server.check_password(ADMIN_PW + "x", h))
        self.assertFalse(server.check_password(ADMIN_PW, "scrypt$1024$8$1$AA$AA"))

    def test_throttle_window(self):
        clock = [0.0]
        t = server.Throttle(lambda: clock[0])
        for _ in range(server.LOGIN_FAILS):
            t.check("bob")
            t.fail("bob")
        with self.assertRaises(server.HTTPError):
            t.check("bob")
        t.check("carol")
        clock[0] += server.LOGIN_WINDOW + 1
        t.check("bob")


if __name__ == "__main__":
    unittest.main()
