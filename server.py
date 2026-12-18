"""Coffer web server. Python 3.10+ standard library only.

Runs on 127.0.0.1 behind an HTTPS reverse proxy. Members sign in with GitHub
or, in local mode, with a username and password. A GitHub user token is used
once to read the numeric user ID and then dropped.

Three ways to decide who gets in:
  Local mode (COFFER_AUTH=local): no GitHub. The installer's one-time code
    creates the admin at /setup. The admin hands out single-use invite and
    password-reset links. Accounts live in their own database (local.db).
  GitHub App mode (COFFER_GITHUB_ORG set): the admin registers a private,
    org-owned GitHub App through /setup with a one-time code from the installer.
    Active org members (numeric IDs, private members included) get in. The
    member list is read with the app's installation token and cached briefly.
  OAuth allowlist mode: COFFER_GITHUB_CLIENT_ID/SECRET plus numeric
    IDs in COFFER_ALLOWED_GITHUB_IDS.

Configuration (environment, normally /etc/coffer/server.env):
  COFFER_PUBLIC_URL          https://pool.example.com (the proxy's URL)
  COFFER_AUTH                local, or unset for GitHub
  COFFER_GITHUB_ORG          organization login (GitHub App mode)
  COFFER_GITHUB_CLIENT_ID    OAuth app client ID (allowlist mode)
  COFFER_GITHUB_CLIENT_SECRET
  COFFER_ALLOWED_GITHUB_IDS  comma-separated numeric IDs
  COFFER_LISTEN              127.0.0.1:8795
  COFFER_DB                  /var/lib/coffer/pool.db (local.db in local mode)
  COFFER_STATE_DIR           defaults to the database's directory; holds
                              bootstrap.json, github-app.json and github-app.pem
"""

from __future__ import annotations

import base64
import contextlib
import datetime
import hashlib
import hmac
import html
import json
import os
import re
import secrets
import sqlite3
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from http import cookies
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

FULL = 10000
PROVIDERS = ("claude", "codex")
FRESH = 300  # a reading older than this is ignored
SESSION_TTL = 12 * 3600
STATE_TTL = 600
PAIR_TTL = 600
MAX_BODY = 16 * 1024
SESSION_COOKIE = "__Host-coffer_session"
STATE_COOKIE = "__Host-coffer_state"
SETUP_COOKIE = "__Host-coffer_setup"
MEMBER_PAGES = 100  # 10,000 members at 100 per page
CODE_ALPHABET = "BCDFGHJKLMNPQRSTVWXZ23456789"
INVITE_TTL = 3 * 86400
RESET_TTL = 86400
LOGIN_FAILS, LOGIN_WINDOW = 5, 900  # per username
HASH_SLOTS = 2  # concurrent scrypt computations (128 MiB each at N=2**17)
WEB = Path(__file__).resolve().parent / "web"

SCHEMA = """
CREATE TABLE IF NOT EXISTS users (id INTEGER PRIMARY KEY, github_id INTEGER UNIQUE NOT NULL,
  login TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS sessions (hash TEXT PRIMARY KEY, user_id INTEGER NOT NULL,
  csrf TEXT NOT NULL, expires INTEGER NOT NULL, bad_codes INTEGER NOT NULL DEFAULT 0);
CREATE TABLE IF NOT EXISTS oauth_states (hash TEXT PRIMARY KEY, verifier TEXT NOT NULL,
  expires INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS setup_states (hash TEXT PRIMARY KEY, expires INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS pledges (user_id INTEGER NOT NULL, provider TEXT NOT NULL,
  pledge_bp INTEGER NOT NULL, PRIMARY KEY (user_id, provider));
CREATE TABLE IF NOT EXISTS readings (user_id INTEGER NOT NULL, provider TEXT NOT NULL,
  remaining INTEGER NOT NULL, reset INTEGER NOT NULL, observed INTEGER NOT NULL,
  blocked INTEGER NOT NULL, PRIMARY KEY (user_id, provider));
CREATE TABLE IF NOT EXISTS pairings (token_hash TEXT PRIMARY KEY, user_code TEXT UNIQUE NOT NULL,
  name TEXT NOT NULL, expires INTEGER NOT NULL, user_id INTEGER);
CREATE TABLE IF NOT EXISTS devices (token_hash TEXT PRIMARY KEY, id TEXT UNIQUE NOT NULL,
  user_id INTEGER NOT NULL, name TEXT NOT NULL, scope TEXT NOT NULL,
  created INTEGER NOT NULL, last_used INTEGER);
"""


LOCAL_SCHEMA = """
CREATE TABLE IF NOT EXISTS users (id INTEGER PRIMARY KEY, github_id INTEGER UNIQUE,
  login TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS accounts (user_id INTEGER PRIMARY KEY REFERENCES users(id),
  username TEXT UNIQUE NOT NULL, pw_hash TEXT NOT NULL, admin INTEGER NOT NULL DEFAULT 0,
  disabled INTEGER NOT NULL DEFAULT 0, created INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS links (hash TEXT PRIMARY KEY, id TEXT UNIQUE NOT NULL,
  kind TEXT NOT NULL, user_id INTEGER, created INTEGER NOT NULL, expires INTEGER NOT NULL);
"""
LINK_GONE = (
    "this link is invalid, used, revoked or expired; ask your admin for a new one"
)


def hash_password(password: str, n: int) -> str:
    """OWASP scrypt: N=2**17, r=8, p=1 by default, 16-byte random salt."""
    salt = os.urandom(16)
    dk = hashlib.scrypt(
        password.encode(), salt=salt, n=n, r=8, p=1, maxmem=256 * n * 8, dklen=32
    )
    return f"scrypt${n}$8$1${b64url(salt)}${b64url(dk)}"


def check_password(password: str, stored: str) -> bool:
    try:
        kind, n, r, p, salt, want = stored.split("$")
        n, r, p = int(n), int(r), int(p)
        if kind != "scrypt" or not (2**14 <= n <= 2**20 and r == 8 and p == 1):
            return False
        pad = "=" * (-len(salt) % 4)
        dk = hashlib.scrypt(
            password.encode(),
            salt=base64.urlsafe_b64decode(salt + pad),
            n=n,
            r=r,
            p=p,
            maxmem=256 * n * r,
            dklen=32,
        )
    except (ValueError, TypeError):
        return False
    return hmac.compare_digest(b64url(dk), want)


def clean_username(raw) -> str:
    name = raw.strip().lower() if isinstance(raw, str) else ""
    if not re.fullmatch(r"[a-z0-9][a-z0-9._-]{1,31}", name):
        raise HTTPError(
            400, "username: 2-32 letters, digits, dots, dashes or underscores"
        )
    return name


def clean_password(raw) -> str:
    if not isinstance(raw, str) or not 12 <= len(raw) <= 128:
        raise HTTPError(400, "password must be 12-128 characters")
    return raw


class Throttle:
    """Refuse a key after LOGIN_FAILS failures inside LOGIN_WINDOW seconds."""

    def __init__(self, clock):
        self.clock = clock
        self.lock = threading.Lock()
        self.fails: dict[str, list[float]] = {}

    def check(self, key: str) -> None:
        with self.lock:
            now = self.clock()
            if len(self.fails) > 10000:
                self.fails = {
                    k: v for k, v in self.fails.items() if v[-1] > now - LOGIN_WINDOW
                }
            recent = [t for t in self.fails.get(key, []) if t > now - LOGIN_WINDOW]
            self.fails[key] = recent
            if len(recent) >= LOGIN_FAILS:
                raise HTTPError(429, "too many failed sign-ins; wait 15 minutes")

    def fail(self, key: str) -> None:
        with self.lock:
            self.fails.setdefault(key, []).append(self.clock())

    def clear(self, key: str) -> None:
        with self.lock:
            self.fails.pop(key, None)


def digest(secret: str) -> str:
    return hashlib.sha256(secret.encode()).hexdigest()


def write_private(path: Path, text: str) -> None:
    """Atomically write a file only the service user can read."""
    tmp = path.with_name(f".{path.name}.{secrets.token_hex(4)}")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "w") as f:
        f.write(text)
        f.flush()
        os.fsync(f.fileno())
    os.replace(tmp, path)


class Config:
    def __init__(self, env=os.environ):
        self.public_url = env.get("COFFER_PUBLIC_URL", "").rstrip("/")
        p = urllib.parse.urlsplit(self.public_url)
        local = p.hostname in ("127.0.0.1", "localhost")
        if p.scheme != "https" and not (p.scheme == "http" and local):
            raise SystemExit("COFFER_PUBLIC_URL must be https://")
        self.origin = f"{p.scheme}://{p.netloc}"
        self.listen = env.get("COFFER_LISTEN", "127.0.0.1:8795")
        self.auth = env.get("COFFER_AUTH", "").strip().lower() or "github"
        if self.auth not in ("github", "local"):
            raise SystemExit("COFFER_AUTH must be local or unset")
        self.local = self.auth == "local"
        self.db = env.get("COFFER_DB") or (
            "/var/lib/coffer/" + ("local.db" if self.local else "pool.db")
        )
        self.state_dir = Path(env.get("COFFER_STATE_DIR") or Path(self.db).parent)
        # Overridable only so tests can stand in a fake GitHub and a short cache.
        self.oauth_base = env.get("COFFER_GITHUB_OAUTH_BASE", "https://github.com")
        self.api_base = env.get("COFFER_GITHUB_API_BASE", "https://api.github.com")
        self.member_ttl = int(env.get("COFFER_MEMBER_TTL", "60"))
        self.member_max_age = int(env.get("COFFER_MEMBER_MAX_AGE", "300"))
        self.org = env.get("COFFER_GITHUB_ORG", "").strip()
        self.team = env.get("COFFER_GITHUB_TEAM", "").strip()
        if self.team and (
            not self.org
            or not re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9_-]{0,99}", self.team)
        ):
            raise SystemExit("Expected a GitHub organization and team slug")
        if self.team:
            self.member_max_age = self.member_ttl
        self.app = None
        self.allowed = None
        self.client_id = self.client_secret = ""
        if self.local:
            github = ("ORG", "TEAM", "CLIENT_ID", "CLIENT_SECRET")
            if any(env.get("COFFER_GITHUB_" + k) for k in github) or env.get(
                "COFFER_ALLOWED_GITHUB_IDS"
            ):
                raise SystemExit("Local mode takes no GitHub settings")
            # Test-only override; never below 2**14.
            self.scrypt_n = int(env.get("COFFER_SCRYPT_N", str(2**17)))
            if self.scrypt_n < 2**14 or self.scrypt_n & (self.scrypt_n - 1):
                raise SystemExit("COFFER_SCRYPT_N must be a power of two >= 16384")
            return
        if self.org:
            if not re.fullmatch(r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,38})", self.org):
                raise SystemExit("COFFER_GITHUB_ORG must be an organization login")
            self.load_app()
            return
        self.client_id = env.get("COFFER_GITHUB_CLIENT_ID", "")
        self.client_secret = env.get("COFFER_GITHUB_CLIENT_SECRET", "")
        if not self.client_id or not self.client_secret:
            raise SystemExit("Set COFFER_GITHUB_ORG, or a GitHub client ID and secret")
        ids = env.get("COFFER_ALLOWED_GITHUB_IDS", "")
        if not re.fullmatch(r"\d+(,\d+)*", ids.replace(" ", "")):
            raise SystemExit("COFFER_ALLOWED_GITHUB_IDS must list numeric GitHub IDs")
        self.allowed = {int(x) for x in ids.replace(" ", "").split(",")}

    @property
    def app_file(self) -> Path:
        return self.state_dir / "github-app.json"

    @property
    def key_file(self) -> Path:
        return self.state_dir / "github-app.pem"

    def load_app(self) -> None:
        if not self.app_file.exists():
            return
        app = json.loads(self.app_file.read_text())
        if app.get("org", "").lower() != self.org.lower():
            raise SystemExit(f"{self.app_file} belongs to another organization")
        self.app = app
        self.client_id = app["client_id"]
        self.client_secret = app["client_secret"]


class Store:
    def __init__(self, path: str, auth: str = "github"):
        self.db = sqlite3.connect(path, check_same_thread=False, isolation_level=None)
        self.db.execute("PRAGMA journal_mode=WAL")
        # One database never mixes local and GitHub identities or their credentials.
        self.db.execute(
            "CREATE TABLE IF NOT EXISTS meta (key TEXT PRIMARY KEY, value TEXT NOT NULL)"
        )
        row = self.db.execute("SELECT value FROM meta WHERE key = 'auth'").fetchone()
        if (
            row is None
            and self.db.execute(
                "SELECT 1 FROM sqlite_master WHERE name = 'users'"
            ).fetchone()
        ):
            row = ("github",)
        if row and row[0] != auth:
            raise SystemExit(f"{path} holds {row[0]} accounts, not {auth}")
        if auth == "local":
            self.db.executescript(LOCAL_SCHEMA)
        self.db.executescript(SCHEMA)
        self.db.execute("INSERT OR IGNORE INTO meta VALUES ('auth', ?)", (auth,))
        self.lock = threading.Lock()

    def q(self, sql, args=()):
        with self.lock:
            return self.db.execute(sql, args).fetchall()

    def tx(self, fn):
        with self.lock:
            self.db.execute("BEGIN IMMEDIATE")
            try:
                out = fn(self.db)
            except BaseException:
                self.db.execute("ROLLBACK")
                raise
            self.db.execute("COMMIT")
            return out


class HTTPError(Exception):
    def __init__(self, status: int, message: str):
        super().__init__(message)
        self.status = status


class NotInstalled(Exception):
    """GitHub answered definitively: no usable installation. Deny everyone."""


class StaleToken(Exception):
    pass


def b64url(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode()


def github(method: str, url: str, token: str | None = None, body=None):
    """One GitHub API call. Returns (status, json, headers); raises OSError when unreachable."""
    headers = {
        "Accept": "application/vnd.github+json",
        "X-GitHub-Api-Version": "2022-11-28",
    }
    if token:
        headers["Authorization"] = "Bearer " + token
    data = None
    if body is not None:
        data = json.dumps(body).encode()
        headers["Content-Type"] = "application/json"
    req = urllib.request.Request(url, data=data, headers=headers, method=method)
    try:
        with urllib.request.urlopen(req, timeout=10) as r:
            return r.status, json.load(r), r.headers
    except urllib.error.HTTPError as e:
        with contextlib.suppress(ValueError):
            return e.code, json.load(e), e.headers
        return e.code, None, e.headers


class OrgMembers:
    """Active org member IDs from the app installation, cached for member_ttl.

    A definitive GitHub answer (app uninstalled, permission withdrawn) empties
    the set at once. When GitHub is unreachable the last list is used until it
    is member_max_age old; after that every check fails with 503.
    """

    def __init__(self, config: Config, clock):
        self.c = config
        self.clock = clock
        self.lock = threading.Lock()
        self.ids: frozenset | None = None
        self.fetched = 0.0
        self.installation = None
        self.token = None
        self.token_expires = 0.0

    def current(self) -> frozenset:
        with self.lock:
            now = self.clock()
            if self.ids is not None and now - self.fetched < self.c.member_ttl:
                return self.ids
            try:
                self.ids = frozenset(self.fetch())
                self.fetched = now
            except NotInstalled:
                self.ids, self.fetched = frozenset(), now
            except (
                OSError,
                ValueError,
                KeyError,
                TypeError,
                subprocess.SubprocessError,
            ):
                if self.ids is None or now - self.fetched >= self.c.member_max_age:
                    raise HTTPError(
                        503, "cannot verify organization membership"
                    ) from None
            return self.ids

    def app_jwt(self) -> str:
        now = int(self.clock())

        def seg(d):
            return b64url(json.dumps(d, separators=(",", ":")).encode())

        signing = (
            seg({"alg": "RS256", "typ": "JWT"})
            + "."
            + seg({"iat": now - 60, "exp": now + 540, "iss": self.c.client_id})
        )
        sig = subprocess.run(
            ["openssl", "dgst", "-sha256", "-sign", str(self.c.key_file)],
            input=signing.encode(),
            capture_output=True,
            check=True,
            timeout=10,
        ).stdout
        return signing + "." + b64url(sig)

    def installation_token(self) -> str:
        if self.token and self.clock() < self.token_expires:
            return self.token
        api, app = self.c.api_base, self.c.app
        if self.installation is None:
            status, doc, _ = github(
                "GET", f"{api}/orgs/{self.c.org}/installation", self.app_jwt()
            )
            if status in (401, 403, 404):
                raise NotInstalled
            if status != 200 or doc["account"]["id"] != app["org_id"]:
                raise ValueError("unexpected installation")
            self.installation = int(doc["id"])
        status, doc, _ = github(
            "POST",
            f"{api}/app/installations/{self.installation}/access_tokens",
            self.app_jwt(),
            {"permissions": {"members": "read"}},
        )
        if status in (401, 403, 404, 422):
            self.installation = None
            raise StaleToken
        if status != 201:
            raise ValueError("token request failed")
        expires = datetime.datetime.fromisoformat(
            doc["expires_at"].replace("Z", "+00:00")
        )
        self.token = doc["token"]
        self.token_expires = min(expires.timestamp(), self.clock() + 3600) - 120
        return self.token

    def fetch(self) -> set:
        for _ in range(2):
            try:
                return self.list_members(self.installation_token())
            except StaleToken:
                self.token = None
        raise NotInstalled

    def list_members(self, token: str) -> set:
        ids = set()
        scope = f"/teams/{self.c.team}" if self.c.team else ""
        url = f"{self.c.api_base}/orgs/{self.c.org}{scope}/members?per_page=100"
        for _ in range(MEMBER_PAGES):
            status, doc, headers = github("GET", url, token)
            if status == 401:
                raise StaleToken
            if status in (403, 404):
                raise NotInstalled
            if status != 200 or not isinstance(doc, list):
                raise ValueError("unexpected member list")
            ids.update(m["id"] for m in doc if type(m.get("id")) is int)
            m = re.search(r'<([^>]+)>;\s*rel="next"', headers.get("Link", ""))
            if not m:
                return ids
            url = m.group(1)
            if not url.startswith(self.c.api_base + "/"):
                raise ValueError("unexpected pagination link")
        raise ValueError("organization too large")


def validate_report(doc, now: int) -> dict:
    """Accept only the normalized record. Anything extra is refused."""
    keys = {"provider", "remaining", "reset", "blocked"}
    if not isinstance(doc, dict) or set(doc) != keys:
        raise HTTPError(400, "report must be {provider, remaining, reset, blocked}")
    provider, remaining, reset, blocked = (
        doc[k] for k in ("provider", "remaining", "reset", "blocked")
    )
    ok = (
        provider in PROVIDERS
        and type(remaining) is int
        and 0 <= remaining <= FULL
        and type(reset) is int
        and now < reset <= now + 8 * 86400
        and type(blocked) is bool
    )
    if not ok:
        raise HTTPError(400, "invalid report")
    return {
        "provider": provider,
        "remaining": remaining,
        "reset": reset,
        "blocked": blocked,
    }


class App:
    def __init__(self, config: Config, store: Store, clock=time.time):
        self.c = config
        self.s = store
        self.clock = clock
        self.org = OrgMembers(config, clock) if config.org else None
        self.setup_lock = threading.Lock()
        self.throttle = Throttle(clock)
        self.hash_slots = threading.BoundedSemaphore(HASH_SLOTS)
        self.dummy_hash = (
            hash_password(secrets.token_urlsafe(16), config.scrypt_n)
            if config.local
            else ""
        )

    def now(self) -> int:
        return int(self.clock())

    def allowed(self, user_id: int, github_id) -> bool:
        if self.c.local:
            return bool(
                self.s.q(
                    "SELECT 1 FROM accounts WHERE user_id = ? AND disabled = 0",
                    (user_id,),
                )
            )
        return github_id in self.members()

    def members(self) -> set | frozenset:
        """Numeric GitHub IDs allowed in right now."""
        if self.org is None:
            return self.c.allowed
        if self.c.app is None:
            raise HTTPError(503, "GitHub App setup is not finished")
        return self.org.current()

    # Identity

    def session(self, cookie_header: str | None):
        if not cookie_header:
            return None
        jar = cookies.SimpleCookie()
        try:
            jar.load(cookie_header)
        except cookies.CookieError:
            return None
        if SESSION_COOKIE not in jar:
            return None
        rows = self.s.q(
            "SELECT s.hash, s.user_id, s.csrf, u.github_id, u.login, s.bad_codes FROM sessions s "
            "JOIN users u ON u.id = s.user_id WHERE s.hash = ? AND s.expires > ?",
            (digest(jar[SESSION_COOKIE].value), self.now()),
        )
        if not rows or not self.allowed(rows[0][1], rows[0][3]):
            return None
        h, uid, csrf, gid, login, bad = rows[0]
        admin = self.c.local and bool(
            self.s.q("SELECT 1 FROM accounts WHERE user_id = ? AND admin = 1", (uid,))
        )
        return {
            "hash": h,
            "user_id": uid,
            "csrf": csrf,
            "login": login,
            "bad_codes": bad,
            "admin": admin,
        }

    def device(self, auth_header: str | None, scope: str):
        if not auth_header or not auth_header.startswith("Bearer "):
            raise HTTPError(401, "missing token")
        rows = self.s.q(
            "SELECT d.token_hash, d.user_id, d.scope, u.github_id, u.login FROM devices d "
            "JOIN users u ON u.id = d.user_id WHERE d.token_hash = ?",
            (digest(auth_header[7:].strip()),),
        )
        if not rows:
            raise HTTPError(401, "token revoked or unknown")
        if not self.allowed(rows[0][1], rows[0][3]):
            raise HTTPError(401, "token revoked or account no longer allowed")
        if scope not in rows[0][2].split():
            raise HTTPError(403, "token lacks scope")
        self.s.q(
            "UPDATE devices SET last_used = ? WHERE token_hash = ?",
            (self.now(), rows[0][0]),
        )
        return {"user_id": rows[0][1], "login": rows[0][4], "token_hash": rows[0][0]}

    def begin_login(self):
        if self.org is not None and self.c.app is None:
            raise HTTPError(503, "GitHub App setup is not finished")
        state = secrets.token_urlsafe(32)
        verifier = secrets.token_urlsafe(48)
        challenge = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest())
        now = self.now()
        self.s.q("DELETE FROM oauth_states WHERE expires <= ?", (now,))
        self.s.q(
            "INSERT INTO oauth_states VALUES (?, ?, ?)",
            (digest(state), verifier, now + STATE_TTL),
        )
        query = urllib.parse.urlencode(
            {
                "client_id": self.c.client_id,
                "redirect_uri": self.c.public_url + "/oauth/callback",
                "state": state,
                "code_challenge": challenge.rstrip(b"=").decode(),
                "code_challenge_method": "S256",
                "allow_signup": "false",
            }
        )
        return self.c.oauth_base + "/login/oauth/authorize?" + query, state

    def finish_login(self, query: str, cookie_header: str | None) -> str:
        params = urllib.parse.parse_qs(query)
        state = (params.get("state") or [""])[0]
        code = (params.get("code") or [""])[0]
        jar = cookies.SimpleCookie()
        with contextlib.suppress(cookies.CookieError):
            jar.load(cookie_header or "")
        bound = jar[STATE_COOKIE].value if STATE_COOKIE in jar else ""
        if not state or not code or not hmac.compare_digest(state, bound):
            raise HTTPError(400, "sign-in expired; start again")

        def take(db):
            row = db.execute(
                "SELECT verifier FROM oauth_states WHERE hash = ? AND expires > ?",
                (digest(state), self.now()),
            ).fetchone()
            db.execute("DELETE FROM oauth_states WHERE hash = ?", (digest(state),))
            return row

        row = self.s.tx(take)
        if not row:
            raise HTTPError(400, "sign-in expired; start again")
        gid, login = self.github_identity(code, row[0])
        if gid not in self.members():
            if self.org is not None:
                raise HTTPError(
                    403,
                    "Ask your GitHub team maintainer for access."
                    if self.c.team
                    else f"this GitHub account is not an active member of {self.c.org}",
                )
            raise HTTPError(403, "this GitHub account is not on the team allowlist")

        def save(db):
            db.execute(
                "INSERT INTO users (github_id, login) VALUES (?, ?) "
                "ON CONFLICT(github_id) DO UPDATE SET login = excluded.login",
                (gid, login),
            )
            uid = db.execute(
                "SELECT id FROM users WHERE github_id = ?", (gid,)
            ).fetchone()[0]
            return self.new_session(db, uid)

        return self.s.tx(save)

    def new_session(self, db, uid: int) -> str:
        token = secrets.token_urlsafe(32)
        db.execute("DELETE FROM sessions WHERE expires <= ?", (self.now(),))
        db.execute(
            "INSERT INTO sessions (hash, user_id, csrf, expires) VALUES (?, ?, ?, ?)",
            (digest(token), uid, secrets.token_urlsafe(32), self.now() + SESSION_TTL),
        )
        return token

    # Local accounts

    def hashing(self, fn):
        """Run one scrypt call; at most HASH_SLOTS run at once."""
        if not self.hash_slots.acquire(timeout=10):
            raise HTTPError(503, "server busy; try again")
        try:
            return fn()
        finally:
            self.hash_slots.release()

    def admin_exists(self) -> bool:
        return bool(self.s.q("SELECT 1 FROM accounts WHERE admin = 1 LIMIT 1"))

    def read_bootstrap(self, mode: str, code: str) -> bool:
        try:
            doc = json.loads((self.c.state_dir / "bootstrap.json").read_text())
        except (OSError, ValueError):
            return False
        return (
            isinstance(doc, dict)
            and doc.get("mode", "app") == mode
            and isinstance(doc.get("hash"), str)
            and isinstance(doc.get("expires"), int)
            and doc["expires"] > self.now()
            and hmac.compare_digest(digest(code.strip()), doc["hash"])
        )

    def create_account(self, db, username: str, pw_hash: str, admin: bool) -> int:
        if db.execute(
            "SELECT 1 FROM accounts WHERE username = ?", (username,)
        ).fetchone():
            raise HTTPError(409, "that username is taken")
        uid = db.execute("INSERT INTO users (login) VALUES (?)", (username,)).lastrowid
        db.execute(
            "INSERT INTO accounts (user_id, username, pw_hash, admin, created) "
            "VALUES (?, ?, ?, ?, ?)",
            (uid, username, pw_hash, int(admin), self.now()),
        )
        return uid

    def bootstrap_admin(self, code: str, username, password, confirm) -> str:
        """Consume the installer's one-time code and create the first admin."""
        username, password = clean_username(username), clean_password(password)
        if password != confirm:
            raise HTTPError(400, "passwords do not match")
        with self.setup_lock:
            if self.admin_exists():
                raise HTTPError(409, "the admin account already exists; sign in")
            if not self.read_bootstrap("local", code):
                raise HTTPError(
                    403,
                    "setup code wrong, used or expired; rerun setup.sh server for a new one",
                )
            pw_hash = self.hashing(lambda: hash_password(password, self.c.scrypt_n))
            (self.c.state_dir / "bootstrap.json").unlink()
            return self.s.tx(
                lambda db: self.new_session(
                    db, self.create_account(db, username, pw_hash, True)
                )
            )

    def local_login(self, doc) -> str:
        doc = doc if isinstance(doc, dict) else {}
        raw, password = doc.get("username"), doc.get("password")
        username = raw.strip().lower()[:64] if isinstance(raw, str) else ""
        if not isinstance(password, str) or not username or len(password) > 128:
            raise HTTPError(401, "wrong username or password")
        self.throttle.check(username)
        row = self.s.q(
            "SELECT user_id, pw_hash, disabled FROM accounts WHERE username = ?",
            (username,),
        )
        stored = row[0][1] if row else self.dummy_hash
        ok = self.hashing(lambda: check_password(password, stored))
        if not row or not ok or row[0][2]:
            self.throttle.fail(username)
            raise HTTPError(401, "wrong username or password")
        self.throttle.clear(username)
        return self.s.tx(lambda db: self.new_session(db, row[0][0]))

    def make_link(self, db, kind: str, user_id, ttl: int) -> dict:
        token = secrets.token_urlsafe(32)
        now = self.now()
        db.execute("DELETE FROM links WHERE expires <= ?", (now,))
        db.execute(
            "INSERT INTO links VALUES (?, ?, ?, ?, ?, ?)",
            (digest(token), secrets.token_hex(6), kind, user_id, now, now + ttl),
        )
        path = "/join#" if kind == "invite" else "/reset#"
        return {"url": self.c.public_url + path + token, "expires": now + ttl}

    def redeem(self, kind: str, doc) -> str | None:
        """Use an invite or reset link once. Token arrives in a POST body only."""
        doc = doc if isinstance(doc, dict) else {}
        token = doc.get("token")
        if not isinstance(token, str) or not re.fullmatch(
            r"[A-Za-z0-9_-]{20,100}", token
        ):
            raise HTTPError(410, LINK_GONE)
        h = digest(token)
        find = "SELECT user_id FROM links WHERE hash = ? AND kind = ? AND expires > ?"
        if not self.s.q(find, (h, kind, self.now())):
            raise HTTPError(410, LINK_GONE)
        username = clean_username(doc.get("username")) if kind == "invite" else ""
        password = clean_password(doc.get("password"))
        pw_hash = self.hashing(lambda: hash_password(password, self.c.scrypt_n))

        def take(db):
            row = db.execute(find, (h, kind, self.now())).fetchone()
            if not row:
                raise HTTPError(410, LINK_GONE)
            db.execute("DELETE FROM links WHERE hash = ?", (h,))
            if kind == "invite":
                return self.new_session(
                    db, self.create_account(db, username, pw_hash, False)
                )
            uid = row[0]
            if not db.execute(
                "UPDATE accounts SET pw_hash = ? WHERE user_id = ? AND disabled = 0",
                (pw_hash, uid),
            ).rowcount:
                raise HTTPError(410, LINK_GONE)
            self.drop_access(db, uid)

        return self.s.tx(take)

    @staticmethod
    def drop_access(db, uid: int) -> None:
        """End every session, device and reset link for one account."""
        db.execute("DELETE FROM sessions WHERE user_id = ?", (uid,))
        db.execute("DELETE FROM devices WHERE user_id = ?", (uid,))
        db.execute("DELETE FROM links WHERE user_id = ?", (uid,))

    def admin_view(self) -> dict:
        now = self.now()
        return {
            "invites": [
                {"id": i, "created": c, "expires": e}
                for i, c, e in self.s.q(
                    "SELECT id, created, expires FROM links WHERE kind = 'invite' "
                    "AND expires > ? ORDER BY created",
                    (now,),
                )
            ],
            "users": [
                {"username": u, "admin": bool(a), "disabled": bool(d)}
                for u, a, d in self.s.q(
                    "SELECT username, admin, disabled FROM accounts ORDER BY username"
                )
            ],
        }

    def admin_invite(self) -> dict:
        return self.s.tx(lambda db: self.make_link(db, "invite", None, INVITE_TTL))

    def admin_revoke_invite(self, doc) -> None:
        link = doc.get("id") if isinstance(doc, dict) else None
        self.s.q("DELETE FROM links WHERE id = ? AND kind = 'invite'", (str(link),))

    def admin_user(self, sess: dict, doc) -> dict:
        doc = doc if isinstance(doc, dict) else {}
        action = doc.get("action")
        name = doc.get("username")

        def act(db):
            row = db.execute(
                "SELECT user_id, disabled FROM accounts WHERE username = ?", (name,)
            ).fetchone()
            if not row:
                raise HTTPError(404, "no such user")
            uid, disabled = row
            if action == "reset":
                if disabled:
                    raise HTTPError(409, "enable the account first")
                db.execute(
                    "DELETE FROM links WHERE kind = 'reset' AND user_id = ?", (uid,)
                )
                return self.make_link(db, "reset", uid, RESET_TTL)
            if uid == sess["user_id"]:
                raise HTTPError(400, "you cannot disable your own account")
            if action == "disable":
                db.execute("UPDATE accounts SET disabled = 1 WHERE user_id = ?", (uid,))
                self.drop_access(db, uid)
            elif action == "enable":
                db.execute("UPDATE accounts SET disabled = 0 WHERE user_id = ?", (uid,))
            else:
                raise HTTPError(400, "action must be reset, disable or enable")
            return {"ok": True}

        return self.s.tx(act)

    def github_identity(self, code: str, verifier: str):
        body = urllib.parse.urlencode(
            {
                "client_id": self.c.client_id,
                "client_secret": self.c.client_secret,
                "code": code,
                "redirect_uri": self.c.public_url + "/oauth/callback",
                "code_verifier": verifier,
            }
        ).encode()
        req = urllib.request.Request(
            self.c.oauth_base + "/login/oauth/access_token",
            data=body,
            headers={"Accept": "application/json"},
        )
        try:
            with urllib.request.urlopen(req, timeout=10) as r:
                access = json.load(r).get("access_token")
            if not isinstance(access, str) or not access:
                raise HTTPError(502, "GitHub refused the sign-in")
            req = urllib.request.Request(
                self.c.api_base + "/user",
                headers={
                    "Authorization": "Bearer " + access,
                    "Accept": "application/vnd.github+json",
                },
            )
            with urllib.request.urlopen(req, timeout=10) as r:
                user = json.load(r)
        except (urllib.error.URLError, ValueError, OSError) as e:
            raise HTTPError(502, "could not reach GitHub") from e
        gid, login = user.get("id"), user.get("login")
        if type(gid) is not int or not isinstance(login, str):
            raise HTTPError(502, "unexpected GitHub response")
        return gid, login[:64]

    # GitHub App registration (manifest flow)

    def manifest(self) -> dict:
        u = self.c.public_url
        return {
            "name": f"coffer-{self.c.org}"[:34],
            "url": u,
            "redirect_url": u + "/setup/callback",
            "callback_urls": [u + "/oauth/callback"],
            "setup_url": u + "/",
            "public": False,
            "request_oauth_on_install": False,
            "hook_attributes": {"url": u + "/github/webhook", "active": False},
            "default_permissions": {"members": "read"},
            "default_events": [],
        }

    def install_url(self) -> str:
        app = self.c.app
        return (
            f"{self.c.oauth_base}/apps/{urllib.parse.quote(app['slug'])}"
            f"/installations/new/permissions?target_id={app['org_id']}"
        )

    def setup_start(self, code: str) -> tuple[str, str]:
        """Consume the installer's one-time code; return (GitHub form action, state)."""
        boot = self.c.state_dir / "bootstrap.json"
        with self.setup_lock:
            if self.c.app is not None:
                raise HTTPError(409, "a GitHub App is already registered")
            if not self.read_bootstrap("app", code):
                raise HTTPError(
                    403,
                    "setup code wrong, used or expired; rerun setup.sh server for a new one",
                )
            boot.unlink()
        state = secrets.token_urlsafe(32)
        now = self.now()
        self.s.q("DELETE FROM setup_states WHERE expires <= ?", (now,))
        self.s.q("INSERT INTO setup_states VALUES (?, ?)", (digest(state), now + 3600))
        org = urllib.parse.quote(self.c.org)
        query = urllib.parse.urlencode({"state": state})
        return (
            f"{self.c.oauth_base}/organizations/{org}/settings/apps/new?{query}",
            state,
        )

    def setup_finish(self, query: str, cookie_header: str | None) -> str:
        """Convert GitHub's manifest code, check the owner and save credentials."""
        params = urllib.parse.parse_qs(query)
        state = (params.get("state") or [""])[0]
        code = (params.get("code") or [""])[0]
        jar = cookies.SimpleCookie()
        with contextlib.suppress(cookies.CookieError):
            jar.load(cookie_header or "")
        bound = jar[SETUP_COOKIE].value if SETUP_COOKIE in jar else ""
        if (
            not state
            or not re.fullmatch(r"[A-Za-z0-9_-]{1,200}", code)
            or not hmac.compare_digest(state, bound)
        ):
            raise HTTPError(400, "setup expired; rerun setup.sh server")

        def take(db):
            row = db.execute(
                "SELECT 1 FROM setup_states WHERE hash = ? AND expires > ?",
                (digest(state), self.now()),
            ).fetchone()
            db.execute("DELETE FROM setup_states WHERE hash = ?", (digest(state),))
            return row

        if not self.s.tx(take):
            raise HTTPError(400, "setup expired; rerun setup.sh server")
        try:
            status, doc, _ = github(
                "POST", f"{self.c.api_base}/app-manifests/{code}/conversions"
            )
        except OSError as e:
            raise HTTPError(502, "could not reach GitHub") from e
        try:
            owner = doc["owner"]
            app = {
                "id": int(doc["id"]),
                "slug": str(doc["slug"]),
                "client_id": str(doc["client_id"]),
                "client_secret": str(doc["client_secret"]),
                "webhook_secret": doc.get("webhook_secret") or "",
                "org": str(owner["login"]),
                "org_id": int(owner["id"]),
            }
            pem = str(doc["pem"])
            owner_type = owner["type"]
        except (KeyError, TypeError, ValueError):
            raise HTTPError(502, "GitHub refused the app registration") from None
        if (
            status != 201
            or owner_type != "Organization"
            or app["org"].lower() != self.c.org.lower()
        ):
            raise HTTPError(
                502, f"the new app is not owned by {self.c.org}; delete it on GitHub"
            )
        if "PRIVATE KEY-----" not in pem:
            raise HTTPError(502, "GitHub returned no private key")
        with self.setup_lock:
            if self.c.app is not None:
                raise HTTPError(409, "a GitHub App is already registered")
            write_private(self.c.key_file, pem)
            write_private(self.c.app_file, json.dumps(app, indent=2) + "\n")
            self.c.load_app()
        return self.install_url()

    # Pool data

    def status(self, user_id: int, with_devices: bool) -> dict:
        now = self.now()
        if self.c.local:
            members = self.s.q(
                "SELECT u.id, u.login FROM users u JOIN accounts a ON a.user_id = u.id "
                "WHERE a.disabled = 0"
            )
        else:
            allowed = self.members()
            members = [
                (uid, login)
                for uid, login, gid in self.s.q(
                    "SELECT id, login, github_id FROM users"
                )
                if gid in allowed
            ]
        ids = {m[0] for m in members}
        pledged = dict.fromkeys(PROVIDERS, 0)
        headroom = dict.fromkeys(PROVIDERS, 0)
        mine = {
            p: {"pledge_bp": 0, "reading": None, "available_bp": 0} for p in PROVIDERS
        }
        rows = self.s.q(
            "SELECT p.user_id, p.provider, p.pledge_bp, r.remaining, r.reset, r.observed, r.blocked "
            "FROM pledges p LEFT JOIN readings r ON r.user_id = p.user_id AND r.provider = p.provider"
        )
        for uid, prov, pledge, remaining, reset, observed, blocked in rows:
            if uid not in ids:
                continue
            pledged[prov] += 1
            fresh = (
                remaining is not None
                and observed > now - FRESH
                and reset > now
                and not blocked
            )
            available = max(0, remaining - (FULL - pledge)) if fresh else 0
            if available > 0:
                headroom[prov] += 1
            if uid == user_id:
                mine[prov] = {
                    "pledge_bp": pledge,
                    "available_bp": available,
                    "reading": None
                    if remaining is None
                    else {
                        "remaining_bp": remaining,
                        "reset": reset,
                        "observed": observed,
                        "blocked": bool(blocked),
                        "fresh": fresh,
                    },
                }
        login = next((m[1] for m in members if m[0] == user_id), "")
        out = {
            "me": login,
            "mine": mine,
            "team": {
                "members": len(members),
                "pledged": pledged,
                "with_headroom": headroom,
            },
            "units": "bp is hundredths of a percent; 10000 = 100%",
        }
        if with_devices:
            out["devices"] = [
                {"id": d[0], "name": d[1], "created": d[2], "last_used": d[3]}
                for d in self.s.q(
                    "SELECT id, name, created, last_used FROM devices WHERE user_id = ? ORDER BY created",
                    (user_id,),
                )
            ]
        return out

    def set_pledge(self, user_id: int, doc) -> None:
        if not isinstance(doc, dict) or doc.get("provider") not in PROVIDERS:
            raise HTTPError(400, "provider must be claude or codex")
        pct = doc.get("percent")
        if type(pct) is not int or not 0 <= pct <= 100:
            raise HTTPError(400, "percent must be a whole number 0-100")
        if pct == 0:
            self.s.q(
                "DELETE FROM pledges WHERE user_id = ? AND provider = ?",
                (user_id, doc["provider"]),
            )
            self.s.q(
                "DELETE FROM readings WHERE user_id = ? AND provider = ?",
                (user_id, doc["provider"]),
            )
        else:
            self.s.q(
                "INSERT INTO pledges VALUES (?, ?, ?) ON CONFLICT(user_id, provider) "
                "DO UPDATE SET pledge_bp = excluded.pledge_bp",
                (user_id, doc["provider"], pct * 100),
            )

    def report(self, user_id: int, doc) -> None:
        r = validate_report(doc, self.now())
        self.s.q(
            "INSERT INTO readings SELECT ?, ?, ?, ?, ?, ? WHERE EXISTS "
            "(SELECT 1 FROM pledges WHERE user_id=? AND provider=?) "
            "ON CONFLICT(user_id, provider) DO UPDATE SET "
            "remaining = excluded.remaining, reset = excluded.reset, observed = excluded.observed, "
            "blocked = excluded.blocked WHERE readings.reset <= excluded.observed OR "
            "(readings.reset = excluded.reset AND excluded.remaining <= readings.remaining)",
            (
                user_id,
                r["provider"],
                r["remaining"],
                r["reset"],
                self.now(),
                int(r["blocked"]),
                user_id,
                r["provider"],
            ),
        )

    def pair_start(self, doc) -> dict:
        token = doc.get("token") if isinstance(doc, dict) else None
        name = doc.get("name", "device") if isinstance(doc, dict) else ""
        if not isinstance(token, str) or not re.fullmatch(
            r"[A-Za-z0-9_-]{40,100}", token
        ):
            raise HTTPError(400, "token must be 40-100 url-safe characters")
        if not isinstance(name, str) or not re.fullmatch(r"[\w .@-]{1,40}", name):
            raise HTTPError(400, "name must be 1-40 plain characters")
        code = "".join(secrets.choice(CODE_ALPHABET) for _ in range(8))
        now = self.now()
        self.s.q("DELETE FROM pairings WHERE expires <= ?", (now,))
        try:
            self.s.q(
                "INSERT INTO pairings VALUES (?, ?, ?, ?, NULL)",
                (digest(token), code, name, now + PAIR_TTL),
            )
        except sqlite3.IntegrityError as e:
            raise HTTPError(409, "pairing already started") from e
        return {
            "user_code": code[:4] + "-" + code[4:],
            "verify_url": self.c.public_url + "/pair",
            "expires_in": PAIR_TTL,
            "interval": 2,
        }

    def pair_approve(self, sess: dict, doc) -> dict:
        raw = doc.get("code", "") if isinstance(doc, dict) else ""
        code = re.sub(r"[\s-]", "", str(raw)).upper()
        if sess["bad_codes"] >= 5:
            raise HTTPError(429, "too many wrong codes; sign out and in again")

        def approve(db):
            row = db.execute(
                "SELECT token_hash, name FROM pairings WHERE user_code = ? AND expires > ? AND user_id IS NULL",
                (code, self.now()),
            ).fetchone()
            if not row:
                db.execute(
                    "UPDATE sessions SET bad_codes = bad_codes + 1 WHERE hash = ?",
                    (sess["hash"],),
                )
                return None
            db.execute("DELETE FROM pairings WHERE token_hash = ?", (row[0],))
            db.execute(
                "INSERT INTO devices VALUES (?, ?, ?, ?, 'report status', ?, NULL)",
                (row[0], secrets.token_hex(6), sess["user_id"], row[1], self.now()),
            )
            return row[1]

        name = self.s.tx(approve)
        if name is None:
            raise HTTPError(404, "no pending device with that code")
        return {"paired": name}

    def pair_poll(self, auth: str | None) -> dict:
        # Approval atomically moves a pending row into devices. Check in that order.
        token = (auth or "")[7:].strip()
        if self.s.q(
            "SELECT 1 FROM pairings WHERE token_hash = ? AND expires > ?",
            (digest(token), self.now()),
        ):
            return {"state": "pending"}
        try:
            self.device(auth, "status")
        except HTTPError as exc:
            if exc.status != 401:
                raise
            raise HTTPError(410, "pairing expired or unknown") from None
        return {"state": "approved"}


LOGO = (
    '<svg width="32" viewBox="0 0 62 52" aria-hidden="true"><path d="M0 45H27V26H49V8H62" '
    'stroke="currentColor" stroke-width="10" fill="none"/></svg>'
)


class Handler(BaseHTTPRequestHandler):
    app: App
    server_version = "coffer"
    sys_version = ""

    def log_message(self, fmt, *args):
        # Path only: query strings can carry OAuth codes.
        sys.stderr.write(
            f"{self.command} {self.path.split('?', 1)[0]} {getattr(self, '_status', '-')}\n"
        )

    def send(self, status: int, body: bytes, ctype: str, extra=()):
        self._status = status
        self.send_response_only(status)
        self.send_header("Date", self.date_time_string())
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "DENY")
        # A no-referrer document submits HTML forms with Origin: null.
        policy = (
            "same-origin" if self.path.split("?", 1)[0] == "/setup" else "no-referrer"
        )
        self.send_header("Referrer-Policy", policy)
        csp = dict(extra).get(
            "Content-Security-Policy",
            "default-src 'self'; frame-ancestors 'none'; form-action 'self'; base-uri 'none'",
        )
        self.send_header("Content-Security-Policy", csp)
        for k, v in extra:
            if k != "Content-Security-Policy":
                self.send_header(k, v)
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)
        self.log_request(status)

    def json(self, status: int, doc, extra=()):
        self.send(status, json.dumps(doc).encode(), "application/json", extra)

    def redirect(self, location: str, extra=()):
        self.send(303, b"", "text/plain", [("Location", location), *extra])

    def cookie(self, name: str, value: str, max_age: int) -> tuple:
        return (
            "Set-Cookie",
            f"{name}={value}; Path=/; Max-Age={max_age}; Secure; HttpOnly; SameSite=Lax",
        )

    def page(self, status: int, inner: str, extra=(), form_to: str | None = None):
        csp = (
            f"default-src 'self'; frame-ancestors 'none'; form-action {form_to}; base-uri 'none'"
            if form_to
            else None
        )
        doc = (
            '<!doctype html>\n<html lang="en">\n<meta charset="utf-8">\n'
            '<meta name="viewport" content="width=device-width,initial-scale=1">\n'
            '<title>Coffer · Setup</title>\n<link rel="stylesheet" href="/app.css">\n'
            f"<main>\n<header><strong>{LOGO}Coffer</strong></header>\n{inner}\n</main>\n</html>\n"
        )
        hdrs = list(extra) + ([("Content-Security-Policy", csp)] if csp else [])
        self.send(status, doc.encode(), "text/html; charset=utf-8", hdrs)

    def form(self) -> dict:
        try:
            n = int(self.headers.get("Content-Length", "0"))
        except ValueError:
            n = -1
        if not 0 <= n <= MAX_BODY:
            raise HTTPError(413, "body too large")
        if "application/x-www-form-urlencoded" not in self.headers.get(
            "Content-Type", ""
        ):
            raise HTTPError(415, "send a form")
        return urllib.parse.parse_qs(self.rfile.read(n).decode(errors="replace"))

    def body(self):
        try:
            n = int(self.headers.get("Content-Length", "0"))
        except ValueError:
            n = -1
        if not 0 <= n <= MAX_BODY:
            raise HTTPError(413, "body too large")
        if "application/json" not in self.headers.get("Content-Type", ""):
            raise HTTPError(415, "send application/json")
        try:
            return json.loads(self.rfile.read(n) or b"null")
        except ValueError as e:
            raise HTTPError(400, "invalid JSON") from e

    def same_origin(self):
        if self.headers.get("Origin") != self.app.c.origin:
            raise HTTPError(403, "cross-origin request refused")

    def admin_post(self):
        sess = self.browser_post()
        if not sess["admin"]:
            raise HTTPError(403, "admins only")
        return sess

    def browser_post(self):
        """A cookie-authenticated write: same origin plus matching CSRF token."""
        sess = self.app.session(self.headers.get("Cookie"))
        if not sess:
            raise HTTPError(401, "sign in first")
        if self.headers.get("Origin") != self.app.c.origin:
            raise HTTPError(403, "cross-origin request refused")
        if not hmac.compare_digest(self.headers.get("X-CSRF-Token", ""), sess["csrf"]):
            raise HTTPError(403, "bad CSRF token")
        return sess

    def do_HEAD(self):
        self.do_GET()

    def do_GET(self):
        try:
            self.route_get(urllib.parse.urlsplit(self.path))
        except HTTPError as e:
            self.json(e.status, {"error": str(e)})

    def do_POST(self):
        try:
            self.route_post(urllib.parse.urlsplit(self.path).path)
        except HTTPError as e:
            self.json(e.status, {"error": str(e)})

    def route_get(self, url):
        app = self.app
        if url.path in ("/", "/pair"):
            self.send(
                200, (WEB / "index.html").read_bytes(), "text/html; charset=utf-8"
            )
        elif url.path == "/app.css":
            self.send(200, (WEB / "app.css").read_bytes(), "text/css; charset=utf-8")
        elif url.path == "/app.js":
            self.send(
                200, (WEB / "app.js").read_bytes(), "text/javascript; charset=utf-8"
            )
        elif url.path == "/healthz":
            self.json(200, {"ok": True})
        elif url.path in ("/join", "/reset") and app.c.local:
            self.send(200, (WEB / "join.html").read_bytes(), "text/html; charset=utf-8")
        elif url.path == "/join.js" and app.c.local:
            self.send(
                200, (WEB / "join.js").read_bytes(), "text/javascript; charset=utf-8"
            )
        elif url.path == "/setup" and app.c.local:
            self.local_setup_page()
        elif app.c.local and url.path in ("/login", "/oauth/callback"):
            raise HTTPError(404, "not found")
        elif url.path == "/login":
            location, state = app.begin_login()
            self.redirect(location, [self.cookie(STATE_COOKIE, state, STATE_TTL)])
        elif url.path == "/oauth/callback":
            token = app.finish_login(url.query, self.headers.get("Cookie"))
            self.redirect(
                "/",
                [
                    self.cookie(STATE_COOKIE, "", 0),
                    self.cookie(SESSION_COOKIE, token, SESSION_TTL),
                ],
            )
        elif url.path == "/setup" and app.org is not None:
            self.setup_page()
        elif url.path == "/setup/callback" and app.org is not None:
            location = app.setup_finish(url.query, self.headers.get("Cookie"))
            self.redirect(location, [self.cookie(SETUP_COOKIE, "", 0)])
        elif url.path == "/api/me":
            auth = {"auth": app.c.auth}
            if (app.org is not None and app.c.app is None) or (
                app.c.local and not app.admin_exists()
            ):
                self.json(200, {"signed_in": False, "setup_pending": True, **auth})
                return
            sess = app.session(self.headers.get("Cookie"))
            if not sess:
                self.json(200, {"signed_in": False, **auth})
                return
            doc = app.status(sess["user_id"], with_devices=True)
            doc.update(signed_in=True, csrf=sess["csrf"], **auth)
            if sess["admin"]:
                doc["admin"] = app.admin_view()
            self.json(200, doc)
        elif url.path == "/api/status":
            dev = app.device(self.headers.get("Authorization"), "status")
            self.json(200, app.status(dev["user_id"], with_devices=False))
        else:
            raise HTTPError(404, "not found")

    def setup_page(self):
        app, org = self.app, html.escape(self.app.c.org)
        if app.c.app is not None:
            self.page(
                200,
                f"<h1>GitHub App registered</h1>\n<p>The private app for <b>{org}</b> reads "
                "organization membership only. Install it on the organization, or "
                "reinstall it after removal.</p>\n"
                f'<a id="login" href="{html.escape(app.install_url())}">Install on GitHub ↗</a>',
            )
            return
        self.page(
            200,
            f"<h1>Connect GitHub</h1>\n<p>Enter the one-time setup code that "
            "<code>setup.sh server</code> printed on the server. You will create a private "
            f"GitHub App owned by <b>{org}</b> with read-only access to members.</p>\n"
            '<form id="pair" method="post" action="/setup"><label for="code">Setup code from your terminal</label>\n'
            '<div class="line"><input id="code" name="code" autocomplete="off" required>'
            "<button>Continue</button></div></form>",
        )

    def local_setup_page(self, error: str = "", status: int = 200):
        if self.app.admin_exists():
            self.page(
                status,
                "<h1>Setup is finished</h1>\n<p>The admin account exists.</p>\n"
                '<a id="login" href="/">Sign in</a>',
            )
            return
        note = f'<p role="alert">{html.escape(error)}</p>\n' if error else ""
        self.page(
            status,
            "<h1>Create the admin account</h1>\n<p>Enter the one-time setup code that "
            "<code>setup.sh server</code> printed on the server, then choose the admin "
            f"username and password.</p>\n{note}"
            '<form class="stack" method="post" action="/setup">'
            '<label for="code">Setup code from your terminal</label>'
            '<input id="code" name="code" autocomplete="off" required>'
            '<label for="username">Admin username</label>'
            '<input id="username" name="username" autocomplete="username" required>'
            '<label for="password">Password (12+ characters)</label>'
            '<input id="password" name="password" type="password" minlength="12" '
            'autocomplete="new-password" required>'
            '<label for="confirm">Repeat password</label>'
            '<input id="confirm" name="confirm" type="password" minlength="12" '
            'autocomplete="new-password" required>'
            "<button>Create admin</button></form>",
        )

    def route_post(self, path):
        app = self.app
        if path == "/setup" and app.c.local:
            self.same_origin()
            f = self.form()
            first = {
                k: (f.get(k) or [""])[0]
                for k in ("code", "username", "password", "confirm")
            }
            try:
                token = app.bootstrap_admin(**first)
            except HTTPError as e:
                self.local_setup_page(str(e), e.status)
                return
            self.redirect("/", [self.cookie(SESSION_COOKIE, token, SESSION_TTL)])
        elif path == "/api/local/login" and app.c.local:
            self.same_origin()
            token = app.local_login(self.body())
            self.json(
                200,
                {"signed_in": True},
                [self.cookie(SESSION_COOKIE, token, SESSION_TTL)],
            )
        elif path in ("/api/local/join", "/api/local/reset") and app.c.local:
            self.same_origin()
            token = app.redeem(
                "invite" if path.endswith("join") else "reset", self.body()
            )
            headers = [self.cookie(SESSION_COOKIE, token, SESSION_TTL)] if token else []
            self.json(200, {"ok": True}, headers)
        elif path == "/api/admin/invite" and app.c.local:
            self.admin_post()
            self.json(200, app.admin_invite())
        elif path == "/api/admin/invite/revoke" and app.c.local:
            self.admin_post()
            app.admin_revoke_invite(self.body())
            self.json(200, {"ok": True})
        elif path == "/api/admin/user" and app.c.local:
            sess = self.admin_post()
            self.json(200, app.admin_user(sess, self.body()))
        elif path == "/setup" and app.org is not None:
            if self.headers.get("Origin") != app.c.origin:
                raise HTTPError(403, "cross-origin request refused")
            code = (self.form().get("code") or [""])[0]
            action, state = app.setup_start(code)
            manifest = html.escape(json.dumps(app.manifest()))
            self.page(
                200,
                f"<h1>Create the app on GitHub</h1>\n<p>GitHub shows a private app for "
                f"<b>{html.escape(app.c.org)}</b> with Members read-only. Create it, then "
                "install it on the organization when GitHub asks.</p>\n"
                f'<form method="post" action="{html.escape(action)}">'
                f'<input type="hidden" name="manifest" value="{manifest}">'
                "<button>Create on GitHub ↗</button></form>",
                [self.cookie(SETUP_COOKIE, state, 3600)],
                form_to=urllib.parse.urlsplit(app.c.oauth_base)
                ._replace(path="")
                .geturl(),
            )
        elif path == "/api/pledge":
            sess = self.browser_post()
            app.set_pledge(sess["user_id"], self.body())
            self.json(200, app.status(sess["user_id"], with_devices=False))
        elif path == "/api/pair/approve":
            sess = self.browser_post()
            self.json(200, app.pair_approve(sess, self.body()))
        elif path == "/api/devices/revoke":
            sess = self.browser_post()
            doc = self.body()
            dev_id = doc.get("id") if isinstance(doc, dict) else None
            app.s.q(
                "DELETE FROM devices WHERE id = ? AND user_id = ?",
                (str(dev_id), sess["user_id"]),
            )
            self.json(200, {"revoked": dev_id})
        elif path == "/logout":
            sess = self.browser_post()
            app.s.q("DELETE FROM sessions WHERE hash = ?", (sess["hash"],))
            self.json(200, {"signed_in": False}, [self.cookie(SESSION_COOKIE, "", 0)])
        elif path == "/api/pair/start":
            self.json(200, app.pair_start(self.body()))
        elif path == "/api/pair/poll":
            self.json(200, app.pair_poll(self.headers.get("Authorization")))
        elif path == "/api/report":
            dev = app.device(self.headers.get("Authorization"), "report")
            app.report(dev["user_id"], self.body())
            self.json(200, app.status(dev["user_id"], with_devices=False))
        elif path == "/api/device/revoke":
            dev = app.device(self.headers.get("Authorization"), "status")
            app.s.q("DELETE FROM devices WHERE token_hash = ?", (dev["token_hash"],))
            self.json(200, {"revoked": True})
        else:
            raise HTTPError(404, "not found")


def make_server(config: Config) -> ThreadingHTTPServer:
    host, port = config.listen.rsplit(":", 1)
    store = Store(config.db, config.auth)
    handler = type("BoundHandler", (Handler,), {"app": App(config, store)})
    return ThreadingHTTPServer((host, int(port)), handler)


def main():
    server = make_server(Config())
    sys.stderr.write(
        f"Coffer listening on {server.server_address[0]}:{server.server_address[1]}\n"
    )
    server.serve_forever()


if __name__ == "__main__":
    main()
