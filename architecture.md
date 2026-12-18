# How Coffer works

Follow the [setup guide](guide.md) to install the service, pair a laptop, or configure local multi-profile switching. Engineers use a GitHub identity or a local account created from an admin's invite link.

## Where the data goes

The browser connects through the installer-managed Caddy service or your existing HTTPS proxy to `server.py` on loopback port 8795. SQLite stores member pledges, normalized quota readings, active capacity leases, worker heartbeats, and queued/completed jobs.

A contributor device runs `reporter.py` through the `coffer` CLI. The engineer approves its pairing code in the browser once. Credentials for Claude Code and Codex stay on the machine running the CLI; the server never receives provider tokens or session files.

## Floor protection and fair allocation

A 20% offer sets an 80% protected floor. At 86% remaining and no active leases, `available_bp` is `600` (6%). Before a task runs, Coffer atomically acquires a lease in SQLite (`BEGIN IMMEDIATE`), checking:

```text
available = remaining - (10000 - pledge_bp) - active_reserved_bp
```

- **Personal priority:** If a reading drops inside the same weekly window with no active or recently settled pool lease, Coffer records personal activity and pauses lending for that `(member, provider)` for 60 seconds (`quiet_until`).
- **One turn per donor account:** By default, at most one active pool lease is held per donor and provider so concurrent requests cannot race past the floor.
- **Donor fairness:** Eligible donors are ranked by `consumed_bp / pledge_bp` (lowest exhaustion fraction first), breaking ties by least-recently-served.
- **Borrower fairness:** Queued jobs are served round-robin across borrowers (`borrower_state.last_served`), then FIFO.

## Execution modes

1. **Team worker dispatch (`coffer worker` + `coffer run`):** A borrower's CLI packs non-ignored workspace files (or `--no-repo` for prompt-only) and submits `POST /api/jobs`. An eligible online contributor worker claims the job under an atomic lease, unpacks into an isolated temp directory with a fresh git baseline, runs `claude -p` or `codex exec`, captures `git diff` as a patch, reports fresh quota, and settles the lease.
2. **Local multi-profile pool (`coffer profile` + `coffer run`):** Each profile has an isolated `CLAUDE_CONFIG_DIR` or `CODEX_HOME`. `coffer run` picks the fairest profile above its floor, acquires a local `flock` lock, executes directly in the current directory, and fails over automatically if a profile hits a rate limit.
