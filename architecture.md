# Team allowance monitor

Follow the [setup guide](README.md) to install the service or pair a laptop. Engineers use a GitHub identity or a local account created from an admin's invite link. Only the server needs a Linux service account.

## Where the data goes

The browser connects through the installer-managed Caddy service or your existing HTTPS proxy to `server.py` on loopback port 8795. GitHub sign-in identifies each member by numeric ID. In GitHub App mode the server lists members of the selected GitHub team, or the whole organization when explicitly selected, with the app's installation token, caches the IDs for 60 seconds and checks them on sign-in and on every browser and device request. In allowlist mode it checks the admin’s list of IDs instead. In local mode it never contacts GitHub. The installer's one-time code creates the admin, the admin issues single-use invite and reset links, and each request checks that the account is not disabled. Local accounts and their sessions and devices live in `local.db`, which the server tags with its mode and never opens for GitHub sign-in. SQLite stores one offer per member and provider. Multiple devices update the same reading.

A laptop runs `reporter.py` through the installed `ai-pool` command. The engineer approves its pairing code in the browser once. The reporter parses Claude Code status line input or a Codex rate-limit response locally. When enabled, a user timer checks the Codex offer every two minutes. For a positive offer, it starts the local CLI over stdio and calls `account/rateLimits/read`. Missing or invalid weekly readings expire without a replacement. Each report contains the provider, remaining percentage in basis points, reset time and blocked flag. The server timestamps receipt. The laptop can read status and submit readings. Only the browser can change the offer.

## What the number means

A 20% offer sets an 80% floor. At 86% remaining, the dashboard estimates 6% capacity. The CLI returns `available_bp: 600`. At 79% remaining, capacity is zero. The monitor cannot reserve that 6% or prevent concurrent use.

Within a weekly window, a higher remaining balance cannot replace a lower one. After reset, the server accepts a new window. Blocked, expired or five-minute-old readings contribute zero. Saving 0 removes the offer and reading. Further reports are ignored until an offer exists again.

Each member sees their own readings and aggregate team counts by provider. The monitor never dispatches jobs.
