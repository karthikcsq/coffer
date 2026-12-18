# Coffer setup guide

[Quick start](README.md)

## Start on a fresh VM

1. Use a dedicated Debian 12+ or Ubuntu 24.04+ VM with Python 3.10+, systemd and `ss` (iproute2). Point your hostname’s DNS A record at the server. If you publish an AAAA record, make sure IPv6 reaches the same host. Allow inbound TCP 80 and 443 in both host and cloud firewalls.
2. Copy [setup.sh](setup.sh) to the VM and run the command below. Replace `coffer.example.com` throughout with your hostname. This sets up local accounts without email or GitHub.

```sh
sudo bash setup.sh server --local --https --url https://coffer.example.com
```

3. Open `https://coffer.example.com/setup` and use the terminal code to create your admin account. Under **Admin**, click **New invite link** and send it privately. Each engineer gets a separate link.
4. Check `curl -fsS https://coffer.example.com/healthz`. Expect `{"ok": true}`. Certificate issuance can take a minute.

The installer checks DNS and ports before installing [Caddy](https://caddyserver.com/docs/automatic-https) from apt. Caddy redirects HTTP, obtains and renews the public certificate, and forwards to `127.0.0.1:8795`. You can also run `sudo bash setup.sh server` and answer the prompts. Choose **y** for automatic HTTPS. A rerun keeps the managed Caddy configuration.

**Existing reverse proxy?** Use `--no-https` instead of `--https` and forward your HTTPS hostname to `127.0.0.1:8795`. The installer refuses to replace a custom Caddyfile or take ports from another web server. Skipping HTTPS setup leaves any existing Caddy service running.

## Local accounts (no GitHub)

The installer prints a one-time code valid for an hour. Open `https://coffer.example.com/setup`, enter the code and choose the admin username and password. Rerunning the installer before then replaces the code. Once the admin exists, reruns print no code and change nothing about accounts. Nobody can sign up without a link.

Signed in as admin, open **Admin** and click **New invite link**. Send it privately. Whoever claims it first can join. It works once and expires after three days. The recipient opens it, chooses a username and a password of 12 or more characters, and lands on the dashboard already signed in. Pending invites can be revoked. **Disable** ends that person's sessions and paired devices at once and blocks sign-in until you click **Enable**. A person who forgets their password gets a **Reset link** from you. The link works once within 24 hours, and using it signs them out everywhere and unpairs their devices. Pairing the reporter and CLI works as described under [Engineer](#engineer).

Local accounts live in `/var/lib/coffer/local.db`, separate from GitHub-mode data. The server refuses to open a database created for the other sign-in mode. Switching modes therefore starts with an empty team. Save the admin password in your password manager. There is one admin and no email recovery. Restoring a backup only helps if you know the password from that backup.

## GitHub sign-in

You need a Linux host with Python 3.10+, systemd and OpenSSL. Have a GitHub organization owner available for registration. In these examples, replace `acme` and `coffer.example.com` with your organization and hostname.

1. **Choose who gets in.** Create a GitHub team such as `coffer-users`. Add the people you want, including yourself if you want dashboard access. Use a team with no child teams for an exact invite list. [GitHub includes members of child teams](https://docs.github.com/en/rest/teams/members#list-team-members).
2. **Route your domain.** Use the [fresh VM DNS and firewall steps](#start-on-a-fresh-vm) or forward an existing HTTPS proxy to `127.0.0.1:8795`. Keep query strings out of proxy logs because the callbacks contain temporary codes.
3. **Install once.** Copy [setup.sh](setup.sh) to the host. Run `sudo bash setup.sh server`. Enter your HTTPS URL, organization login and team slug. The slug is the last part of `github.com/orgs/acme/teams/coffer-users`. The equivalent single command is below.

```sh
sudo bash setup.sh server --https --url https://coffer.example.com --org acme --team coffer-users
```

4. **Connect GitHub.** The installer prints a one-time code. The organization owner opens `https://coffer.example.com/setup`, enters the code and clicks **Create on GitHub**. Approve the private app and install it on your organization. GitHub sends the app credentials directly to your server through the [manifest flow](https://docs.github.com/en/apps/sharing-github-apps/registering-a-github-app-from-a-manifest). The app requests read-only Members access. You never copy a client secret.
5. **Verify and invite.** Open your pool URL and sign in as a team member. In a different browser, verify that an organization member outside the team receives a 403. Send engineers the pool URL. Only those who want local reporting or CLI access need the installer.

### Manage access

Add or remove people in GitHub Teams. The pool checks numeric GitHub IDs on sign-in and on every browser and reporter request. A team membership check is cached for 60 seconds. Once that cache expires, a GitHub outage blocks access until verification succeeds. Removing a member denies access after refresh. Re-adding them may restore an unexpired session or existing device, so revoke unwanted devices under **Devices**.

To admit everyone in the organization, explicitly replace `--team coffer-users` with `--all-members` or enter `*` at the team prompt. In that mode only, the pool can use a cached list up to five minutes old during a GitHub outage. A missing or inaccessible team never triggers organization-wide access.

The setup code expires in one hour. Rerun the same install command for a new code before registration. Once registered, `/setup` provides a reinstall link. Keep the database and app keys under `/var/lib/coffer` private. Check service health with `curl -fsS https://coffer.example.com/healthz`.

### OAuth allowlist mode

For individual GitHub accounts, use an allowlist. [Create a GitHub OAuth app](https://github.com/settings/applications/new) with callback `https://coffer.example.com/oauth/callback`, look up each member's numeric ID at `https://api.github.com/users/NAME`, and run:

```sh
sudo bash setup.sh server --url https://coffer.example.com --github-client-id Iv1.abc123 --allow 1234,5678
```

It prompts for the client secret, or reads `COFFER_GITHUB_CLIENT_SECRET`. Rerun with a new `--allow` list to add or remove members; the saved secret is kept. A removed member loses their browser session and every reporter token on the next request.

## Engineer

Open `https://coffer.example.com`, sign in with GitHub or with the username your invite link created, pick a provider, set a percentage and save. Saving 0 withdraws the offer and deletes your reading. Sign out with the button at the top.

### Automatic readings

Use the same [setup.sh](setup.sh) on your Mac or Linux laptop. You need Python 3.10+ and a signed-in CLI for each provider you use. Choose the flags you want. For both providers, run once without sudo.

```sh
bash setup.sh client https://coffer.example.com --codex --statusline --worker
```

The installer opens your pool and prints a code. Approve it under **Devices**. Save an offer above zero for each provider in the dashboard. Commands live in `~/.local/bin`.

**Codex only**. Omit `--statusline`. Every two minutes a systemd user timer on Linux or LaunchAgent on macOS checks your offer. With a positive offer it asks your installed [Codex app-server](https://learn.chatgpt.com/docs/app-server) for the current weekly window. No chat is started. Setting the offer to zero stops Codex reads. The timer keeps checking the pool so future offers resume automatically. The laptop must be awake and the user scheduler running.

Already paired with this version? Run `coffer install-codex` to enable the timer. Run `coffer codex-once` to test immediately or `coffer uninstall-codex` to stop the timer. Run `coffer install-codex` again if the CLI moves. For a custom scheduler you can still pipe a fresh rate-limit response into `coffer report`.

**Claude only**. Omit `--codex`. The `--statusline` flag preserves existing status lines and prints manual integration instructions if needed. Restart Claude Code and send a prompt for your first reading.

Run tasks against spare team capacity (or local profiles) with:

```sh
coffer run "Fix the failing unit test"
coffer run --provider codex --apply "Add edge-case tests"
```

Use `coffer install-worker` (or `coffer worker` in the foreground) to serve pool jobs when your offer is above 0%. Undo with `coffer uninstall-worker`.

Agents on the paired laptop read JSON with:

```sh
coffer status --json
coffer run --json "Summarize current test failures"
```

`mine` holds only your rows. `team.with_headroom` counts members with a fresh reading above their floor. Values ending in `_bp` are hundredths of a percent, so a 20% offer at 86% remaining shows `available_bp: 600`. Readings older than five minutes are ignored.

## What leaves the laptop

The reporter parses Claude statusLine or Codex app-server JSON locally and sends only `provider`, `remaining`, `reset` and `blocked`. The server refuses any other field. Pairing sends your device name. AI session IDs, paths, model names and provider credentials stay on the machine. The reporter never reads provider credential files.

## Revocation

Each paired device appears under **Devices** with a Revoke button. `coffer unpair` stops automatic Codex reporting, revokes the current device and deletes its local token. Device tokens can report and read status. They cannot change offers, pair devices or act in the browser.

## Security notes

Local passwords are hashed with scrypt at OWASP parameters (N=2^17, r=8, p=1) and a random 16-byte salt per password. At most two hashes run at once. Five failed sign-ins lock that username for 15 minutes. Unknown usernames take the same time as known ones. Invite, reset and setup secrets are stored only as SHA-256 hashes. Invite and reset links carry their secret in the URL fragment, which browsers never send to the server or proxy. The page posts it once in a request body, and a single transaction consumes the link. Local sign-in and link pages require a same-origin `Origin` header.

Sign-in uses GitHub OAuth with a state cookie and PKCE. App setup needs the installer's one-time code, sent in a POST body from the pool's origin. The manifest `state` is single use and bound to a cookie in the browser that entered the code. App JWTs are signed with `openssl` from the saved key. Installation tokens are requested with Members read only. The GitHub token is used once to read the numeric ID and then discarded. Sessions, device tokens and OAuth states are stored as SHA-256 hashes. Browser writes need a same-origin `Origin` header and a per-session CSRF token. Cookies are `__Host-`, `Secure`, `HttpOnly` and `SameSite=Lax`. Logs record method, path and status only, never query strings or headers. Pairing codes expire after ten minutes, and a session is locked out after five wrong codes.

See [how the monitor works](architecture.md) for the data flow and weekly floor calculation.

## Develop

```sh
python3 -m unittest -q            # fake GitHub and GitHub App, local accounts, disposable installs
python3 bundle.py                 # regenerate setup.sh after editing installer.sh or any embedded file
```

`installer.sh` is the source for `setup.sh`. The tests fail if `setup.sh` is stale.

## Troubleshooting

For HTTPS, check the DNS records and ports first. Then run `systemctl status caddy coffer` and `journalctl -u caddy -n 50`. The installer does not edit DNS or firewall rules.

For a missing Codex reading, confirm `codex login status`, save a positive Codex percentage and run `~/.local/bin/coffer codex-once`. A plan without a weekly window cannot report one. Check `systemctl --user status coffer-codex.timer` on Linux or `launchctl print gui/$(id -u)/com.coffer.codex` on macOS.

In local mode, a 429 at sign-in means five wrong passwords for that username in 15 minutes. A 410 on a link means it was used, revoked or expired; the admin issues a new one. A 403 after sign-in means check the configured team slug and membership (or, in allowlist mode, not in `--allow`). Members cannot sign in until the app is installed on the organization. A 503 means the pool could not reach GitHub to check membership within the configured cache window. "Pool unreachable" from `coffer` means the proxy or service is down: check `systemctl status coffer` and `journalctl -u coffer`. If GitHub reports a redirect mismatch, the OAuth app's callback URL must equal `--url` plus `/oauth/callback`.
