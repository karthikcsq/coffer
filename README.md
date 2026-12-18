# Coffer

**Coffer lets your team pool spare Claude Code and Codex capacity—or switch automatically across multiple accounts on one machine.**

Each teammate sets a weekly percentage once (for example, 20% leaves an 80% protected floor for their own work). Coffer monitors remaining allowance, reserves capacity atomically, pauses lending if personal activity is detected, and dispatches `coffer run` tasks across contributors with room to spare.

## Join your team

Open the invite your admin sent. Choose a username and password, pick Claude Code or Codex, then set your percentage and click **Save**.

On your Mac or Linux laptop (Python 3.10+), install `coffer` with your team’s URL:

```sh
curl -fsSLo setup.sh https://raw.githubusercontent.com/karthikcsq/coffer/main/setup.sh
bash setup.sh client https://coffer.example.com --codex --statusline --worker
```

Enter the terminal code under **Devices**.

- `--codex` polls Codex limits every 2 minutes while your offer is above 0%.
- `--statusline` reports Claude Code limits on session updates.
- `--worker` runs a background pool worker so teammates can use your spare capacity above your protected floor.

## Run tasks from the pool

```sh
coffer run "Fix the failing unit test in auth.py"
coffer run --provider claude --apply "Refactor parser.py"
coffer run --continue "Now add regression tests"
coffer status
```

Coffer packages tracked/unignored files, routes the job to the contributor with the lowest consumed share of their pledge, runs it in an isolated temporary directory, prints the output, and saves any diff to `.coffer/last.patch` (or applies it directly with `--apply`).

## Multiple local accounts (one machine or shared VM)

Manage multiple signed-in Claude Code or Codex profiles with automatic failover and baseline protection:

```sh
coffer profile add acct1 --provider claude --pledge 100
coffer profile login acct1
coffer profile add acct2 --provider codex --pledge 50
coffer profile login acct2
coffer profiles
coffer run "Finish implementing the dashboard"
```

Coffer isolates each profile under `CLAUDE_CONFIG_DIR` or `CODEX_HOME`, locks the active profile during a run, and automatically switches to the next available profile when one hits its floor or rate limit.

## Start a team

Point a domain at a fresh Debian 12+ or Ubuntu 24.04+ VM. Open TCP ports 80 and 443. Replace the example URL below with your domain.

```sh
curl -fsSLo setup.sh https://raw.githubusercontent.com/karthikcsq/coffer/main/setup.sh
sudo bash setup.sh server --local --https --url https://coffer.example.com
```

Open the setup URL printed by the installer. Enter the one-time code and create your admin account. Save the password in a password manager.

Choose **Admin → New invite link** and send a separate link privately to each teammate. Each link works once and expires after three days. No email server or GitHub organization is required.

[Setup guide](guide.md) · [GitHub sign-in](guide.md#github-sign-in) · [How Coffer works](architecture.md)
