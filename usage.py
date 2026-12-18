"""Normalize one provider quota payload into the pool's local quota record.

parse_usage(raw, now) accepts either:

- Claude Code statusLine stdin JSON. Documented at
  https://code.claude.com/docs/en/statusline: rate_limits.five_hour and
  rate_limits.seven_day each carry used_percentage (0-100) and resets_at
  (Unix epoch seconds). rate_limits is absent for non-subscribers and before
  the first API response; each window may be absent independently, and Claude
  Code drops a window once resets_at passes.
- Codex app-server account/rateLimits/read JSON (codex-cli 0.177 generated
  schema): a GetAccountRateLimitsResponse, its JSON-RPC envelope
  {"id", "result"}, or an account/rateLimits/updated notification
  {"method", "params"}. Windows carry usedPercent, windowDurationMins and
  resetsAt (Unix seconds).

It returns only {provider, remaining, reset, observed, blocked}. Session ids,
paths, account ids, model names and costs in the input are never copied out.
The function does pure parsing: no file, credential, network or process access.
"""

from __future__ import annotations

import json
import math
from decimal import ROUND_CEILING, Decimal, InvalidOperation

__all__ = ["parse_usage"]

FULL = 10000  # basis points
WEEK_MINUTES = 7 * 24 * 60
MAX_RAW = 1 << 20


def parse_usage(raw: str, now: int) -> dict:
    if isinstance(now, bool) or not isinstance(now, int) or now < 0:
        raise ValueError("now must be a non-negative integer epoch")
    if not isinstance(raw, str):
        raise ValueError("raw must be a string")
    if len(raw) > MAX_RAW:
        raise ValueError("payload too large")
    try:
        doc = json.loads(raw, parse_constant=_reject_constant)
    except (json.JSONDecodeError, RecursionError) as e:
        raise ValueError("invalid JSON") from e
    if not isinstance(doc, dict):
        raise ValueError("payload must be a JSON object")

    if "rate_limits" in doc:
        return _claude(doc["rate_limits"], now)
    codex = _codex_body(doc)
    if codex is not None:
        return _codex(codex, now)
    raise ValueError("no recognized rate limit data")


def _reject_constant(name):
    raise ValueError(f"non-finite number {name}")


def _used_bp(value) -> int:
    """Used share in basis points, rounded up so remaining is never overstated."""
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise ValueError("used percentage must be a number")
    if isinstance(value, float) and not math.isfinite(value):
        raise ValueError("used percentage must be finite")
    if value < 0:
        raise ValueError("used percentage must be non-negative")
    try:
        bp = (Decimal(str(value)) * 100).to_integral_value(rounding=ROUND_CEILING)
    except InvalidOperation as e:
        raise ValueError("bad used percentage") from e
    return min(int(bp), FULL)


def _epoch(value, now: int) -> int:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise ValueError("reset must be epoch seconds")
    if isinstance(value, float) and (not math.isfinite(value) or value != int(value)):
        raise ValueError("reset must be whole epoch seconds")
    value = int(value)
    if value <= now:
        raise ValueError("reset is not in the future; reading is stale")
    return value


def _result(
    provider: str, weekly_used: int, reset: int, now: int, blocked: bool
) -> dict:
    return {
        "provider": provider,
        "remaining": FULL - weekly_used,
        "reset": reset,
        "observed": now,
        "blocked": bool(blocked),
    }


# Claude Code statusLine


def _claude(limits, now: int) -> dict:
    if not isinstance(limits, dict):
        raise ValueError("rate_limits must be an object")
    week = limits.get("seven_day")
    if not isinstance(week, dict):
        raise ValueError("rate_limits.seven_day missing")
    if "used_percentage" not in week or "resets_at" not in week:
        raise ValueError("rate_limits.seven_day incomplete")
    used = _used_bp(week["used_percentage"])
    reset = _epoch(week["resets_at"], now)

    blocked = used >= FULL
    short = limits.get("five_hour")
    if short is not None:
        if not isinstance(short, dict):
            raise ValueError("rate_limits.five_hour must be an object")
        s_used = _used_bp(short.get("used_percentage"))
        s_reset = short.get("resets_at")
        # A window past its reset is no longer in force.
        if s_used >= FULL and _live(s_reset, now):
            blocked = True
    return _result("claude", used, reset, now, blocked)


def _live(reset, now: int) -> bool:
    try:
        _epoch(reset, now)
    except ValueError:
        if reset is None:
            return True  # unknown reset: assume still in force
        if isinstance(reset, bool) or not isinstance(reset, (int, float)):
            raise
        return False
    return True


# Codex app-server


def _codex_body(doc: dict):
    for candidate in (doc, doc.get("result"), doc.get("params")):
        if isinstance(candidate, dict) and (
            "rateLimits" in candidate or "rateLimitsByLimitId" in candidate
        ):
            return candidate
    return None


def _codex(body: dict, now: int) -> dict:
    snap = None
    by_id = body.get("rateLimitsByLimitId")
    if isinstance(by_id, dict) and isinstance(by_id.get("codex"), dict):
        snap = by_id["codex"]
    elif isinstance(body.get("rateLimits"), dict):
        snap = body["rateLimits"]
    if snap is None:
        raise ValueError("rateLimits missing")

    windows = []
    for key in ("primary", "secondary"):
        w = snap.get(key)
        if w is None:
            continue
        if not isinstance(w, dict) or "usedPercent" not in w:
            raise ValueError(f"rateLimits.{key} invalid")
        mins = w.get("windowDurationMins")
        if mins is not None and (isinstance(mins, bool) or not isinstance(mins, int)):
            raise ValueError(f"rateLimits.{key}.windowDurationMins invalid")
        windows.append((key, w, mins))

    weekly = [t for t in windows if t[2] == WEEK_MINUTES]
    if weekly:
        week = weekly[0]
    else:
        raise ValueError("no weekly window in rateLimits")

    _, w, _ = week
    used = _used_bp(w["usedPercent"])
    reset = _epoch(w.get("resetsAt"), now)

    blocked = used >= FULL
    for key, sw, mins in windows:
        if sw is w or (mins is not None and mins > WEEK_MINUTES):
            continue
        if _used_bp(sw["usedPercent"]) >= FULL and _live(sw.get("resetsAt"), now):
            blocked = True
    # The backend's own verdict wins when it says usage is not allowed.
    if body.get("ordinaryUsageAllowed") is False:
        blocked = True
    return _result("codex", used, reset, now, blocked)
