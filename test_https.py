"""Automatic HTTPS in the admin installer, run against mocked apt-get, caddy, systemctl, ss and DNS.

Runs installer.sh into a scratch root with AI_POOL_NO_SYSTEMD=1. Nothing privileged runs:
every system command the HTTPS path calls is a stub on PATH that records its arguments.
"""

import os
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
STOCK = """# The Caddyfile is an easy way to configure your Caddy web server.
:80 {
\t# Set this path to your site's directory.
\troot * /usr/share/caddy

\t# Enable the static file server.
\tfile_server
}
"""
MARK = (
    "# Managed by ai-pool setup.sh; rerun setup.sh to change, edits here are replaced."
)

STUBS = {
    # Each stub appends "name args" to $MOCK_LOG.
    "systemctl": 'echo "systemctl $*" >>"$MOCK_LOG"',
    "ss": 'echo "ss $*" >>"$MOCK_LOG"; [ -z "${MOCK_SS-}" ] || printf "%s\\n" "$MOCK_SS"',
    "hostname": 'printf "%s\\n" "${MOCK_LOCAL_ADDRS-}"',
    "getent": 'echo "getent $*" >>"$MOCK_LOG"\n'
    '[ "$1" = ahosts ] && [ -n "${MOCK_DNS-}" ] || exit 2\n'
    'printf "%s STREAM %s\\n" "$MOCK_DNS" "$2"',
    "apt-get": 'echo "apt-get $*" >>"$MOCK_LOG"\n'
    'case $* in *install*) cp "$MOCK_BIN/caddy.pkg" "$MOCK_BIN/caddy"\n'
    '  mkdir -p "$AI_POOL_ROOT/etc/caddy"\n'
    '  [ -f "$AI_POOL_ROOT/etc/caddy/Caddyfile" ] || cp "$MOCK_STOCK" "$AI_POOL_ROOT/etc/caddy/Caddyfile";;\n'
    "esac",
    "caddy.pkg": 'echo "caddy $*" >>"$MOCK_LOG"; [ -z "${MOCK_CADDY_INVALID-}" ]',
}


@unittest.skipIf(shutil.which("caddy"), "a real caddy on PATH would shadow the stub")
class HttpsInstallerTest(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="https-test-"))
        self.addCleanup(shutil.rmtree, self.tmp)
        self.bin = self.tmp / "bin"
        self.bin.mkdir()
        for name, body in STUBS.items():
            stub = self.bin / name
            stub.write_text("#!/bin/sh\n" + body + "\n")
            stub.chmod(0o755)
        (self.tmp / "stock").write_text(STOCK)
        self.root = self.tmp / "root"
        self.log = self.tmp / "log"
        self.log.touch()
        self.caddyfile = self.root / "etc/caddy/Caddyfile"
        self.env = {
            **os.environ,
            "PATH": f"{self.bin}:{os.environ['PATH']}",
            "AI_POOL_ROOT": str(self.root),
            "AI_POOL_NO_SYSTEMD": "1",
            "TMPDIR": str(self.tmp),
            "MOCK_LOG": str(self.log),
            "MOCK_BIN": str(self.bin),
            "MOCK_STOCK": str(self.tmp / "stock"),
            "MOCK_DNS": "203.0.113.7",
            "MOCK_LOCAL_ADDRS": "203.0.113.7 10.0.0.4",
        }

    def run_server(self, *args, stdin=subprocess.DEVNULL, **env):
        return subprocess.run(
            ["bash", str(HERE / "setup.sh"), "server", "--local", *args],
            env={**self.env, **env},
            stdin=stdin,
            capture_output=True,
            text=True,
            timeout=60,
        )

    def calls(self):
        return self.log.read_text().splitlines()

    def install_caddy(self, caddyfile=STOCK):
        shutil.copy(self.bin / "caddy.pkg", self.bin / "caddy")
        self.caddyfile.parent.mkdir(parents=True, exist_ok=True)
        self.caddyfile.write_text(caddyfile)

    def assert_untouched(self, result, message):
        self.assertNotEqual(result.returncode, 0, result.stdout)
        self.assertIn(message, result.stderr)
        self.assertFalse(
            (self.root / "opt").exists(), "files installed before the refusal"
        )
        self.assertFalse(
            any(c.startswith(("apt-get", "systemctl", "caddy")) for c in self.calls())
        )

    def test_fresh_install_gets_caddy_and_proxies_loopback(self):
        r = self.run_server("--url", "https://Pool.Example.com/", "--https")
        self.assertEqual(r.returncode, 0, r.stderr)
        calls = self.calls()
        self.assertIn("apt-get update -q", calls)
        self.assertIn("apt-get install -y -q caddy", calls)
        text = self.caddyfile.read_text()
        self.assertTrue(text.startswith(MARK))
        self.assertIn("exclude http.log.error", text)
        self.assertIn("pool.example.com {\n\treverse_proxy 127.0.0.1:8795", text)
        config = (self.root / "etc/ai-pool-server/server.env").read_text()
        self.assertIn("AI_POOL_PUBLIC_URL=https://pool.example.com\n", config)
        self.assertTrue(
            any(c.startswith("caddy validate --adapter caddyfile") for c in calls)
        )
        self.assertIn("systemctl enable caddy.service", calls)
        self.assertIn("systemctl reload-or-restart caddy.service", calls)
        self.assertIn("Caddy serves https://pool.example.com", r.stdout)
        self.assertIn("/setup", r.stdout)
        self.assertEqual(list(self.caddyfile.parent.glob(".Caddyfile.*")), [])

    def test_rerun_keeps_https_without_flag_and_skips_apt(self):
        self.assertEqual(
            self.run_server("--url", "https://pool.example.com", "--https").returncode,
            0,
        )
        self.log.write_text("")
        ss = 'LISTEN 0 4096 *:443 *:* users:(("caddy",pid=9,fd=7))'
        r = self.run_server("--url", "https://pool.example.com", MOCK_SS=ss)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertFalse(any(c.startswith("apt-get") for c in self.calls()))
        self.assertIn("systemctl reload-or-restart caddy.service", self.calls())
        self.assertIn("pool.example.com {", self.caddyfile.read_text())

    def test_existing_stock_caddy_is_taken_over(self):
        self.install_caddy()
        ss = 'LISTEN 0 4096 *:80 *:* users:(("caddy",pid=9,fd=7))'
        r = self.run_server("--url", "https://pool.example.com", "--https", MOCK_SS=ss)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertTrue(self.caddyfile.read_text().startswith(MARK))

    def test_refuses_caddyfile_with_other_sites(self):
        site = "blog.example.com {\n\tfile_server\n}\n"
        self.install_caddy(site)
        r = self.run_server("--url", "https://pool.example.com", "--https")
        self.assert_untouched(r, "already serves other sites")
        self.assertEqual(self.caddyfile.read_text(), site)

    def test_refuses_other_listener_on_80_or_443(self):
        ss = 'LISTEN 0 511 0.0.0.0:80 0.0.0.0:* users:(("nginx",pid=5,fd=6))'
        r = self.run_server("--url", "https://pool.example.com", "--https", MOCK_SS=ss)
        self.assert_untouched(r, "Another program listens on port 80 or 443")

    def test_refuses_bad_hosts_and_ports_before_changes(self):
        cases = {
            "https://203.0.113.7": "not an IP address",
            "https://localhost": "not an IP address",
            "https://pool.internal": "cannot get a public certificate",
            "https://pool.example.com/pool": "no path",
            "https://pool.example.com:8443": "port 443 only",
        }
        for url, message in cases.items():
            with self.subTest(url=url):
                self.assert_untouched(self.run_server("--url", url, "--https"), message)
        r = self.run_server(
            "--url", "https://pool.example.com", "--https", "--port", "443"
        )
        self.assert_untouched(r, "collides with HTTPS")

    def test_refuses_unresolved_dns(self):
        r = self.run_server("--url", "https://pool.example.com", "--https", MOCK_DNS="")
        self.assert_untouched(r, "does not resolve yet")

    def test_dns_elsewhere_warns_but_proceeds(self):
        r = self.run_server(
            "--url", "https://pool.example.com", "--https", MOCK_LOCAL_ADDRS="10.0.0.4"
        )
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("not an address on this machine", r.stderr)

    def test_invalid_generated_config_leaves_caddyfile(self):
        self.install_caddy()
        r = self.run_server(
            "--url", "https://pool.example.com", "--https", MOCK_CADDY_INVALID="1"
        )
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("left unchanged", r.stderr)
        self.assertEqual(self.caddyfile.read_text(), STOCK)
        self.assertNotIn("systemctl reload-or-restart caddy.service", self.calls())

    def test_proxy_mode_unchanged_without_flag(self):
        r = self.run_server("--url", "https://pool.example.com")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(self.calls(), [])
        self.assertFalse(self.caddyfile.exists())
        r = self.run_server("--url", "https://pool.example.com", "--no-https")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(self.calls(), [])

    def test_interactive_offer(self):
        for answer, expect_caddy in (("n\n", False), ("y\n", True)):
            with self.subTest(answer=answer):
                shutil.rmtree(self.root, ignore_errors=True)
                self.log.write_text("")
                primary, secondary = os.openpty()
                try:
                    os.write(primary, answer.encode())
                    r = self.run_server(
                        "--url", "https://pool.example.com", stdin=secondary
                    )
                finally:
                    os.close(primary)
                    os.close(secondary)
                self.assertEqual(r.returncode, 0, r.stderr)
                self.assertIn("Set up automatic HTTPS with Caddy", r.stderr)
                self.assertEqual(self.caddyfile.exists(), expect_caddy)


if __name__ == "__main__":
    unittest.main()
