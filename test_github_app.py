"""GitHub App mode against a fake GitHub: registration, authorization, removal, re-install.

The fake verifies app JWTs with a real RSA key from openssl. Nothing touches real
GitHub, the real HOME or systemd.
"""

import hashlib
import html
import http.client
import json
import os
import re
import secrets
import shutil
import subprocess
import sys
import tempfile
import time
import unittest
import urllib.parse
from pathlib import Path

from test_server import ALICE, BOB, HERE, MALLORY, FakeGitHub, Pool, pair

ORG, ORG_ID = "acme", 9000
APP_SECRET = "app-client-secret-" + "x" * 20
CLIENT_ID = "Iv23liFakeApp"


class FakeApp(FakeGitHub):
    """Adds the manifest conversion, installation and member-list endpoints."""

    secret = APP_SECRET
    keydir: Path
    conversions: dict = {}  # code -> owner
    installation = None
    members: list = []
    inst_tokens: dict = {}
    token_permissions: list = []
    fail_members = False

    def reply(self, doc, status=200, headers=()):
        body = json.dumps(doc).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        for k, v in headers:
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body)

    def jwt_ok(self):
        token = self.headers.get("Authorization", "")[7:]
        try:
            head, payload, sig = token.split(".")
            claims = json.loads(urlsafe(payload))
            assert json.loads(urlsafe(head))["alg"] == "RS256"
            assert claims["iss"] == CLIENT_ID and claims["exp"] > time.time()
        except (ValueError, AssertionError, KeyError):
            return False
        sig_file = self.keydir / f"sig-{secrets.token_hex(4)}"
        sig_file.write_bytes(urlsafe(sig))
        r = subprocess.run(
            [
                "openssl",
                "dgst",
                "-sha256",
                "-verify",
                str(self.keydir / "pub.pem"),
                "-signature",
                str(sig_file),
            ],
            input=f"{head}.{payload}".encode(),
            capture_output=True,
        )
        sig_file.unlink()
        return r.returncode == 0

    def do_POST(self):
        path = urllib.parse.urlsplit(self.path).path
        m = re.fullmatch(r"/app-manifests/([^/]+)/conversions", path)
        if m:
            owner = self.conversions.pop(m.group(1), None)
            if not owner:
                self.reply({"message": "Not Found"}, 404)
                return
            self.reply(
                {
                    "id": 77,
                    "slug": "ai-pool-acme",
                    "client_id": CLIENT_ID,
                    "client_secret": APP_SECRET,
                    "webhook_secret": None,
                    "pem": (self.keydir / "key.pem").read_text(),
                    "owner": owner,
                },
                201,
            )
            return
        m = re.fullmatch(r"/app/installations/(\d+)/access_tokens", path)
        if m:
            n = int(self.headers.get("Content-Length", "0"))
            body = json.loads(self.rfile.read(n) or b"{}")
            if not self.jwt_ok():
                self.reply({"message": "bad jwt"}, 401)
                return
            if int(m.group(1)) != FakeApp.installation:
                self.reply({"message": "Not Found"}, 404)
                return
            FakeApp.token_permissions.append(body.get("permissions"))
            token = "ghs_" + secrets.token_hex(8)
            FakeApp.inst_tokens[token] = FakeApp.installation
            self.reply({"token": token, "expires_at": "2999-01-01T00:00:00Z"}, 201)
            return
        super().do_POST()

    def do_GET(self):
        url = urllib.parse.urlsplit(self.path)
        if url.path == f"/orgs/{ORG}/installation":
            if not self.jwt_ok():
                self.reply({"message": "bad jwt"}, 401)
            elif FakeApp.installation is None:
                self.reply({"message": "Not Found"}, 404)
            else:
                self.reply(
                    {
                        "id": FakeApp.installation,
                        "account": {"id": ORG_ID, "login": ORG},
                    }
                )
            return
        if url.path in (
            f"/orgs/{ORG}/members",
            f"/orgs/{ORG}/teams/ai-pool-users/members",
        ):
            roster = FakeApp.members
            if FakeApp.team_only and url.path == f"/orgs/{ORG}/members":
                roster = [ALICE, BOB, MALLORY]
            token = self.headers.get("Authorization", "")[7:]
            if FakeApp.fail_members:
                self.reply({"message": "boom"}, 500)
                return
            inst = FakeApp.inst_tokens.get(token)
            if inst is None or inst != FakeApp.installation:
                self.reply({"message": "Bad credentials"}, 401)
                return
            # One member per page so the server must follow Link headers.
            page = int(urllib.parse.parse_qs(url.query).get("page", ["1"])[0])
            rows = roster[page - 1 : page]
            links = []
            if page < len(roster):
                nxt = f"http://{self.headers['Host']}{url.path}?per_page=100&page={page + 1}"
                links.append(("Link", f'<{nxt}>; rel="next"'))
            self.reply([{"id": i, "login": f"u{i}"} for i in rows], 200, links)
            return
        super().do_GET()


def urlsafe(seg: str) -> bytes:
    import base64

    return base64.urlsafe_b64decode(seg + "=" * (-len(seg) % 4))


def form_post(pool, path, fields, headers=None):
    c = http.client.HTTPConnection("127.0.0.1", pool.port, timeout=5)
    h = {"Content-Type": "application/x-www-form-urlencoded", "Origin": pool.url}
    h.update(headers or {})
    c.request("POST", path, urllib.parse.urlencode(fields), h)
    r = c.getresponse()
    body = r.read().decode()
    c.close()
    return r.status, r.headers, body


def write_bootstrap(state: Path, code: str):
    state.mkdir(parents=True, exist_ok=True)
    (state / "bootstrap.json").write_text(
        json.dumps(
            {
                "hash": hashlib.sha256(code.encode()).hexdigest(),
                "expires": int(time.time()) + 3600,
            }
        )
    )


class AppModeTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.keydir = Path(tempfile.mkdtemp())
        subprocess.run(
            ["openssl", "genrsa", "-out", str(cls.keydir / "key.pem"), "2048"],
            check=True,
            capture_output=True,
        )
        subprocess.run(
            [
                "openssl",
                "rsa",
                "-in",
                str(cls.keydir / "key.pem"),
                "-pubout",
                "-out",
                str(cls.keydir / "pub.pem"),
            ],
            check=True,
            capture_output=True,
        )
        FakeApp.keydir = cls.keydir

    @classmethod
    def tearDownClass(cls):
        shutil.rmtree(cls.keydir)

    def setUp(self):
        FakeApp.team_only = False
        FakeApp.conversions, FakeApp.inst_tokens, FakeApp.token_permissions = {}, {}, []
        FakeApp.installation, FakeApp.members, FakeApp.fail_members = None, [], False
        self.tmp = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.tmp)

    def start(self, **env):
        env = {
            "AI_POOL_GITHUB_ORG": ORG,
            "AI_POOL_MEMBER_TTL": "1",
            "AI_POOL_MEMBER_MAX_AGE": "2",
            **env,
        }
        pool = Pool(self.tmp, env_extra=env, gh_handler=FakeApp)
        self.addCleanup(pool.close)
        return pool

    def register(self, pool, code, owner=None):
        """Bootstrap code -> manifest form -> simulated GitHub redirect back."""
        status, headers, page = form_post(pool, "/setup", {"code": code})
        self.assertEqual(status, 200, page)
        action = html.unescape(re.search(r'action="([^"]+)"', page).group(1))
        manifest = json.loads(
            html.unescape(re.search(r'name="manifest" value="([^"]+)"', page).group(1))
        )
        cookie = re.search(r"(__Host-aipool_setup=[^;]+)", headers["Set-Cookie"]).group(
            1
        )
        state = urllib.parse.parse_qs(urllib.parse.urlsplit(action).query)["state"][0]
        conv = "conv" + secrets.token_hex(6)
        FakeApp.conversions[conv] = owner or {
            "login": ORG,
            "id": ORG_ID,
            "type": "Organization",
        }
        cb = f"/setup/callback?code={conv}&state={state}"
        return action, manifest, cookie, cb, conv, headers

    def test_register_authorize_remove_reinstall(self):
        self.check_lifecycle("")

    def test_team_only_denies_other_org_members_and_removed_devices(self):
        FakeApp.team_only = True
        self.check_lifecycle("ai-pool-users")

    def check_lifecycle(self, team):
        state = self.tmp
        code = secrets.token_urlsafe(24)
        write_bootstrap(state, code)
        pool = self.start(AI_POOL_GITHUB_TEAM=team)
        self.assertEqual(
            pool.request("GET", "/api/me")[2],
            {"signed_in": False, "setup_pending": True, "auth": "github"},
        )
        self.assertEqual(pool.request("GET", "/login")[0], 503)

        # The bootstrap code is required, from this origin, and works once.
        self.assertEqual(
            form_post(pool, "/setup", {"code": code}, {"Origin": "https://evil"})[0],
            403,
        )
        self.assertEqual(form_post(pool, "/setup", {"code": "guess"})[0], 403)
        self.assertEqual(form_post(pool, "/setup", {})[0], 403)
        action, manifest, cookie, cb, conv, headers = self.register(pool, code)
        self.assertFalse((state / "bootstrap.json").exists())
        self.assertEqual(form_post(pool, "/setup", {"code": code})[0], 403)
        self.assertTrue(
            action.startswith(
                f"{pool.gh_url}/organizations/{ORG}/settings/apps/new?state="
            )
        )
        self.assertIn(f"form-action {pool.gh_url}", headers["Content-Security-Policy"])
        self.assertEqual(manifest["default_permissions"], {"members": "read"})
        self.assertEqual(manifest["default_events"], [])
        self.assertIs(manifest["public"], False)
        self.assertEqual(manifest["redirect_url"], pool.url + "/setup/callback")
        self.assertEqual(manifest["callback_urls"], [pool.url + "/oauth/callback"])

        # State is bound to the browser cookie and single use.
        self.assertEqual(
            pool.request("GET", cb, headers={"Cookie": "__Host-aipool_setup=other"})[0],
            400,
        )
        self.assertEqual(pool.request("GET", cb)[0], 400)
        status, h, _ = pool.request("GET", cb, headers={"Cookie": cookie})
        self.assertEqual(status, 303)
        self.assertEqual(
            h["Location"],
            f"{pool.gh_url}/apps/ai-pool-acme/installations/new/permissions?target_id={ORG_ID}",
        )
        self.assertEqual(pool.request("GET", cb, headers={"Cookie": cookie})[0], 400)
        for name in ("github-app.json", "github-app.pem"):
            self.assertEqual((state / name).stat().st_mode & 0o777, 0o600)
        saved = json.loads((state / "github-app.json").read_text())
        self.assertEqual(
            (saved["org"], saved["org_id"], saved["client_id"]),
            (ORG, ORG_ID, CLIENT_ID),
        )
        self.assertNotIn("pem", saved)
        self.assertIn("Install on GitHub", pool.request("GET", "/setup")[2])
        write_bootstrap(state, code)
        self.assertEqual(form_post(pool, "/setup", {"code": code})[0], 409)

        # Installed: active members (including private ones) get in; others do not.
        FakeApp.installation, FakeApp.members = 11, [ALICE, BOB]
        status, doc, mallory = pool.sign_in(MALLORY, "mallory")
        self.assertEqual(status, 403)
        self.assertIn(
            "team maintainer" if team else "active member of acme", doc["error"]
        )
        _, _, alice = pool.sign_in(ALICE, "alice")
        _, _, bob = pool.sign_in(BOB, "bob")
        self.assertEqual(FakeApp.token_permissions[0], {"members": "read"})
        alice.post("/api/pledge", {"provider": "claude", "percent": 20})
        self.assertEqual(alice.me()["team"]["members"], 2)
        home = self.tmp / "alice-home"
        rc, _, err = pair(
            pool,
            alice,
            home,
            [sys.executable, "-I", "-B", str(HERE / "reporter.py"), "pair", pool.url],
        )
        self.assertEqual(rc, 0, err)
        token = json.loads((home / ".config/ai-pool/config.json").read_text())["token"]
        auth = {"Authorization": "Bearer " + token}
        self.assertEqual(pool.request("GET", "/api/status", headers=auth)[0], 200)

        # Removed from the org: browser session and device token stop within the TTL.
        FakeApp.members = [BOB]
        time.sleep(1.1)
        self.assertEqual(alice.me(), {"signed_in": False, "auth": "github"})
        self.assertEqual(pool.request("GET", "/api/status", headers=auth)[0], 401)
        self.assertEqual(bob.me()["team"]["members"], 1)

        # App uninstalled: everyone is denied at the next refresh.
        FakeApp.installation, FakeApp.inst_tokens = None, {}
        time.sleep(1.1)
        self.assertEqual(bob.me(), {"signed_in": False, "auth": "github"})

        # Reinstalled under a new installation ID: access returns, IDs unchanged.
        FakeApp.installation, FakeApp.members = 12, [ALICE, BOB]
        time.sleep(1.1)
        self.assertTrue(bob.me()["signed_in"])
        self.assertEqual(pool.request("GET", "/api/status", headers=auth)[0], 200)

        # GitHub unreachable: the last list serves until MAX_AGE, then fail closed.
        FakeApp.fail_members = True
        if team:
            time.sleep(1.1)
            self.assertEqual(pool.request("GET", "/api/status", headers=auth)[0], 503)
            return
        FakeApp.inst_tokens = {}
        time.sleep(1.1)
        self.assertTrue(bob.me()["signed_in"])
        time.sleep(1.0)
        self.assertEqual(
            pool.request("GET", "/api/me", headers={"Cookie": bob.cookie})[0], 503
        )
        self.assertEqual(pool.request("GET", "/api/status", headers=auth)[0], 503)

        log = (self.tmp / "server.log").read_text()
        self.assertIn("GET /setup/callback 303", log)
        for secret in [code, conv, APP_SECRET, "PRIVATE KEY", "ghs_", token]:
            self.assertNotIn(secret, log)

    def test_wrong_owner_is_not_saved(self):
        code = secrets.token_urlsafe(24)
        write_bootstrap(self.tmp, code)
        pool = self.start()
        *_, cookie, cb, _, _ = self.register(
            pool, code, owner={"login": "someone", "id": 5, "type": "User"}
        )
        status, _, doc = pool.request("GET", cb, headers={"Cookie": cookie})
        self.assertEqual(status, 502)
        self.assertIn("not owned by acme", doc["error"])
        self.assertFalse((self.tmp / "github-app.json").exists())
        self.assertFalse((self.tmp / "github-app.pem").exists())

    def test_installer_prints_one_time_code(self):
        script = self.tmp / "dl/setup.sh"
        script.parent.mkdir()
        shutil.copy(HERE / "setup.sh", script)
        root = self.tmp / "root"
        env = {
            "PATH": os.environ["PATH"],
            "TMPDIR": tempfile.gettempdir(),
            "HOME": str(self.tmp / "admin"),
            "AI_POOL_ROOT": str(root),
            "AI_POOL_NO_SYSTEMD": "1",
        }
        args = [
            "bash",
            str(script),
            "server",
            "--url",
            "https://pool.example.com",
            "--team",
            "ai-pool-users",
            "--org",
            ORG,
        ]
        r = subprocess.run(
            args, env=env, capture_output=True, text=True, stdin=subprocess.DEVNULL
        )
        self.assertEqual(r.returncode, 0, r.stderr)
        code = re.search(r"^    (\S+)$", r.stdout, re.M).group(1)
        state = root / "var/lib/ai-pool-server"
        self.assertEqual(state.stat().st_mode & 0o777, 0o700)
        self.assertEqual((state / "bootstrap.json").stat().st_mode & 0o777, 0o600)
        self.assertNotIn(code, (state / "bootstrap.json").read_text())
        env_text = (root / "etc/ai-pool-server/server.env").read_text()
        self.assertIn(f"AI_POOL_GITHUB_ORG={ORG}\n", env_text)
        self.assertIn("AI_POOL_GITHUB_TEAM=ai-pool-users", env_text)
        self.assertNotIn("SECRET", env_text)
        for option in (
            [],
            ["--team", "../admins"],
            ["--team", "staff", "--all-members"],
        ):
            ret = subprocess.run(
                args[:5] + option + args[-2:],
                env=env,
                capture_output=True,
                stdin=subprocess.DEVNULL,
            )
            self.assertNotEqual(ret.returncode, 0)
        bad = subprocess.run(
            args[:-1] + ["bad org!"],
            env=env,
            capture_output=True,
            text=True,
            stdin=subprocess.DEVNULL,
        )
        self.assertNotEqual(bad.returncode, 0)

        env_file = self.tmp / "server.env"
        env_file.write_text(
            env_text.replace("https://pool.example.com", "http://127.0.0.1")
        )
        pool = Pool(
            self.tmp,
            env_file,
            root / "opt/ai-pool-server/server.py",
            db=state / "pool.db",
            gh_handler=FakeApp,
        )
        self.addCleanup(pool.close)
        self.assertEqual(form_post(pool, "/setup", {"code": code})[0], 200)
        self.assertEqual(form_post(pool, "/setup", {"code": code})[0], 403)


if __name__ == "__main__":
    unittest.main()
