"""Fairness and capacity reservation math for Coffer.

Pure functions only: no SQLite, network, or subprocess access. Used by both
server.py (inside SQLite transactions) and runner.py (for local multi-profile
pools).
"""

from __future__ import annotations

from fractions import Fraction

__all__ = [
    "DEFAULT_RESERVE_BP",
    "FRESH",
    "FULL",
    "LEASE_TTL",
    "QUIET_TTL",
    "WORKER_TTL",
    "donor_headroom",
    "exhaustion_fraction",
    "pick_donor",
    "pick_queued_job",
]

FULL = 10000  # 100.00% in basis points
FRESH = 300  # readings older than 5 minutes are stale
QUIET_TTL = 60  # seconds to pause lending after unattributed personal drain
DEFAULT_RESERVE_BP = 100  # 1.00% hold per in-flight turn
LEASE_TTL = 600  # max seconds an active lease stays held without completion
WORKER_TTL = 45  # seconds before a silent worker is considered offline


def donor_headroom(
    *,
    pledge_bp: int,
    remaining: int | None,
    reset: int | None,
    observed: int | None,
    blocked: bool,
    quiet_until: int,
    reserved_bp: int,
    active_leases: int,
    now: int,
    fresh_ttl: int = FRESH,
    max_concurrent: int = 1,
) -> int:
    """Return remaining lendable basis points above the donor's protected floor."""
    if pledge_bp <= 0:
        return 0
    if remaining is None or reset is None or observed is None:
        return 0
    if observed <= now - fresh_ttl or reset <= now or blocked:
        return 0
    if quiet_until > now:
        return 0
    if active_leases >= max_concurrent:
        return 0
    floor_bp = FULL - pledge_bp
    return max(0, remaining - floor_bp - reserved_bp)


def exhaustion_fraction(pledge_bp: int, available_bp: int) -> Fraction:
    """Fraction of the donor's pledge already consumed (0 = untouched, 1 = full)."""
    if pledge_bp <= 0:
        return Fraction(1, 1)
    consumed = max(0, min(pledge_bp, pledge_bp - available_bp))
    return Fraction(consumed, pledge_bp)


def pick_donor(candidates: list[dict], *, min_bp: int = 1) -> dict | None:
    """Pick the fairest eligible donor: lowest pledge exhaustion, then LRU."""
    eligible = [c for c in candidates if c.get("available_bp", 0) >= min_bp]
    if not eligible:
        return None
    return min(
        eligible,
        key=lambda c: (
            exhaustion_fraction(c["pledge_bp"], c["available_bp"]),
            c.get("last_served", 0),
            c.get("user_id", 0),
            str(c.get("name", "")),
        ),
    )


def pick_queued_job(
    jobs: list[dict], borrower_last_served: dict[int, int]
) -> dict | None:
    """Pick the next queued job fairly across borrowers (round-robin, then FIFO)."""
    if not jobs:
        return None
    return min(
        jobs,
        key=lambda j: (
            borrower_last_served.get(j["borrower_id"], 0),
            j["created"],
            j["seq"],
        ),
    )
