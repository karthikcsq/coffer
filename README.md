# Coffer

See how much Claude Code and Codex capacity your team has left. Each person picks a weekly percentage to offer. Teammates see how many people have room, and each person sees their own balance.

If you offer 20% and have 86% left, Coffer counts 6% as available. It monitors usage only. It can’t transfer tokens or run work on another person’s account.

## Join your team

Open the invite your admin sent. Choose a username and password, pick Claude Code or Codex, then set your percentage and click **Save**.

To keep your balance current, run this once on your Mac or Linux laptop with Python 3.10 or newer. Use your team’s URL.

```sh
curl -fsSLo setup.sh https://raw.githubusercontent.com/karthikcsq/coffer/main/setup.sh
bash setup.sh client https://coffer.example.com --codex --statusline
```

Keep `--codex` for Codex and `--statusline` for Claude Code. Enter the terminal code under **Devices**. Codex updates every two minutes while you have an offer. For Claude Code, start a new session and send a prompt.

Check your balance with `coffer status`. Agents can use `coffer status --json`.

## Start a team

Point a domain at a fresh Debian 12+ or Ubuntu 24.04+ VM. Open TCP ports 80 and 443. Replace the example URL below with your domain.

```sh
curl -fsSLo setup.sh https://raw.githubusercontent.com/karthikcsq/coffer/main/setup.sh
sudo bash setup.sh server --local --https --url https://coffer.example.com
```

Open the setup URL printed by the installer. Enter the one-time code and create your admin account. Save the password in a password manager.

Choose **Admin → New invite link** and send a separate link privately to each teammate. Each link works once and expires after three days. No email server or GitHub organization is required.

[Setup guide](guide.md) · [GitHub sign-in](guide.md#github-sign-in) · [How Coffer works](architecture.md)
