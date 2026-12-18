"""Unit tests for Coffer's fairness and floor reservation math."""

import unittest
from fractions import Fraction

from allocator import (
    FULL,
    donor_headroom,
    exhaustion_fraction,
    pick_donor,
    pick_queued_job,
)


class AllocatorTests(unittest.TestCase):
    def test_donor_headroom_guards(self):
        now = 1000
        base = dict(
            pledge_bp=2000,
            remaining=8600,
            reset=now + 3600,
            observed=now - 10,
            blocked=False,
            quiet_until=0,
            reserved_bp=0,
            active_leases=0,
            now=now,
        )
        self.assertEqual(donor_headroom(**base), 600)
        self.assertEqual(donor_headroom(**{**base, "pledge_bp": 0}), 0)
        self.assertEqual(donor_headroom(**{**base, "remaining": None}), 0)
        self.assertEqual(donor_headroom(**{**base, "observed": now - 300}), 0)
        self.assertEqual(donor_headroom(**{**base, "reset": now}), 0)
        self.assertEqual(donor_headroom(**{**base, "blocked": True}), 0)
        self.assertEqual(donor_headroom(**{**base, "quiet_until": now + 1}), 0)
        self.assertEqual(donor_headroom(**{**base, "active_leases": 1}), 0)
        self.assertEqual(donor_headroom(**{**base, "reserved_bp": 250}), 350)
        self.assertEqual(donor_headroom(**{**base, "remaining": 8000}), 0)
        self.assertEqual(donor_headroom(**{**base, "remaining": 7500}), 0)
        self.assertEqual(
            donor_headroom(**{**base, "pledge_bp": 10000, "remaining": FULL}), FULL
        )

    def test_pick_donor_lowest_exhaustion_then_lru(self):
        self.assertEqual(exhaustion_fraction(2000, 1000), Fraction(1, 2))
        self.assertEqual(exhaustion_fraction(4000, 3000), Fraction(1, 4))
        cands = [
            {"user_id": 1, "pledge_bp": 2000, "available_bp": 1000, "last_served": 10},
            {"user_id": 2, "pledge_bp": 4000, "available_bp": 3000, "last_served": 50},
            {"user_id": 3, "pledge_bp": 1000, "available_bp": 400, "last_served": 5},
        ]
        self.assertEqual(pick_donor(cands)["user_id"], 2)

        # Tie on exhaustion ratio: oldest last_served wins
        tied = [
            {"user_id": 1, "pledge_bp": 2000, "available_bp": 1000, "last_served": 20},
            {"user_id": 2, "pledge_bp": 4000, "available_bp": 2000, "last_served": 10},
        ]
        self.assertEqual(pick_donor(tied)["user_id"], 2)
        self.assertIsNone(
            pick_donor(
                [{"user_id": 1, "pledge_bp": 2000, "available_bp": 0, "last_served": 0}]
            )
        )

    def test_pick_queued_job_borrower_round_robin(self):
        jobs = [
            {"id": "j1", "borrower_id": 1, "created": 10, "seq": 1},
            {"id": "j2", "borrower_id": 1, "created": 11, "seq": 2},
            {"id": "j3", "borrower_id": 2, "created": 12, "seq": 3},
        ]
        last = {1: 100, 2: 50}
        self.assertEqual(pick_queued_job(jobs, last)["id"], "j3")
        last[2] = 200
        self.assertEqual(pick_queued_job(jobs, last)["id"], "j1")


if __name__ == "__main__":
    unittest.main()
