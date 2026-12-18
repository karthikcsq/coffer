import builtins
import json
import os
import subprocess
import unittest
from unittest import mock

from usage import parse_usage

NOW = 1_738_400_000
WEEK_RESET = 1_738_857_600
SHORT_RESET = 1_738_425_600


def claude(seven=None, five=None, **extra):
    limits = {}
    if seven is not None:
        limits["seven_day"] = seven
    if five is not None:
        limits["five_hour"] = five
    doc = {
        "session_id": "secret-session",
        "transcript_path": "/home/u/.claude/projects/x.jsonl",
        "cwd": "/home/u/private",
        "cost": {"total_cost_usd": 1.5},
        "rate_limits": limits,
    }
    doc.update(extra)
    return json.dumps(doc)


def codex_resp(primary=None, secondary=None, allowed=True, by_id=False):
    snap = {
        "limitId": "codex",
        "limitName": None,
        "normalModelSlug": None,
        "primary": primary,
        "secondary": secondary,
        "credits": None,
        "individualLimit": None,
        "spendControlReached": None,
        "planType": "plus",
        "rateLimitReachedType": None,
    }
    body = {
        "ordinaryUsageAllowed": allowed,
        "rateLimits": snap,
        "rateLimitsByLimitId": {"codex": snap} if by_id else None,
        "rateLimitResetCredits": None,
        "accountId": "acct-secret",
        "rateLimitUpsell": None,
    }
    return body


def win(used, mins, reset):
    return {"usedPercent": used, "windowDurationMins": mins, "resetsAt": reset}


class ClaudeTests(unittest.TestCase):
    def test_documented_example(self):
        raw = claude(
            {"used_percentage": 41.2, "resets_at": WEEK_RESET},
            {"used_percentage": 23.5, "resets_at": SHORT_RESET},
        )
        self.assertEqual(
            parse_usage(raw, NOW),
            {
                "provider": "claude",
                "remaining": 5880,
                "reset": WEEK_RESET,
                "observed": NOW,
                "blocked": False,
            },
        )

    def test_output_has_no_session_data(self):
        raw = claude({"used_percentage": 10, "resets_at": WEEK_RESET})
        out = parse_usage(raw, NOW)
        self.assertEqual(
            set(out), {"provider", "remaining", "reset", "observed", "blocked"}
        )
        text = json.dumps(out)
        for leak in ("secret", "/home", "jsonl", "1.5"):
            self.assertNotIn(leak, text)

    def test_rounds_remaining_down(self):
        raw = claude({"used_percentage": 12.345, "resets_at": WEEK_RESET})
        self.assertEqual(parse_usage(raw, NOW)["remaining"], 8765)

    def test_five_hour_exhausted_blocks(self):
        raw = claude(
            {"used_percentage": 30, "resets_at": WEEK_RESET},
            {"used_percentage": 100, "resets_at": SHORT_RESET},
        )
        self.assertTrue(parse_usage(raw, NOW)["blocked"])

    def test_expired_five_hour_does_not_block(self):
        raw = claude(
            {"used_percentage": 30, "resets_at": WEEK_RESET},
            {"used_percentage": 100, "resets_at": NOW - 1},
        )
        self.assertFalse(parse_usage(raw, NOW)["blocked"])

    def test_missing_five_hour_ok(self):
        raw = claude({"used_percentage": 0, "resets_at": WEEK_RESET})
        out = parse_usage(raw, NOW)
        self.assertEqual(out["remaining"], 10000)
        self.assertFalse(out["blocked"])

    def test_weekly_exhausted(self):
        raw = claude({"used_percentage": 100, "resets_at": WEEK_RESET})
        out = parse_usage(raw, NOW)
        self.assertEqual(out["remaining"], 0)
        self.assertTrue(out["blocked"])

    def test_over_100_clamps(self):
        raw = claude({"used_percentage": 104.2, "resets_at": WEEK_RESET})
        self.assertEqual(parse_usage(raw, NOW)["remaining"], 0)

    def test_invalid(self):
        bad = [
            "",
            "not json",
            "[]",
            json.dumps({"model": {"id": "x"}}),
            json.dumps({"rate_limits": None}),
            claude(five={"used_percentage": 5, "resets_at": SHORT_RESET}),
            claude({"used_percentage": 5}),
            claude({"resets_at": WEEK_RESET}),
            claude({"used_percentage": "5", "resets_at": WEEK_RESET}),
            claude({"used_percentage": True, "resets_at": WEEK_RESET}),
            claude({"used_percentage": -1, "resets_at": WEEK_RESET}),
            claude({"used_percentage": None, "resets_at": WEEK_RESET}),
            claude({"used_percentage": 5, "resets_at": "2026-01-01T00:00:00Z"}),
            claude({"used_percentage": 5, "resets_at": NOW}),
            claude({"used_percentage": 5, "resets_at": 1.5e9 + 0.5}),
            claude(
                {"used_percentage": 5, "resets_at": WEEK_RESET},
                {"used_percentage": "x", "resets_at": SHORT_RESET},
            ),
            '{"rate_limits":{"seven_day":{"used_percentage":NaN,"resets_at":1738857600}}}',
            '{"rate_limits":{"seven_day":{"used_percentage":Infinity,"resets_at":1738857600}}}',
        ]
        for raw in bad:
            with self.subTest(raw=raw[:80]), self.assertRaises(ValueError):
                parse_usage(raw, NOW)

    def test_bad_now(self):
        raw = claude({"used_percentage": 5, "resets_at": WEEK_RESET})
        for now in (None, True, -1, 1.5, "1"):
            with self.subTest(now=now), self.assertRaises(ValueError):
                parse_usage(raw, now)

    def test_bad_raw_type(self):
        with self.assertRaises(ValueError):
            parse_usage(b"{}", NOW)

    def test_deep_nesting_is_value_error(self):
        with self.assertRaises(ValueError):
            parse_usage("[" * 200000 + "]" * 200000, NOW)


class CodexTests(unittest.TestCase):
    def test_plus_layout(self):
        body = codex_resp(win(80, 300, SHORT_RESET), win(25.5, 10080, WEEK_RESET))
        out = parse_usage(json.dumps(body), NOW)
        self.assertEqual(
            out,
            {
                "provider": "codex",
                "remaining": 7450,
                "reset": WEEK_RESET,
                "observed": NOW,
                "blocked": False,
            },
        )
        self.assertNotIn("acct-secret", json.dumps(out))

    def test_jsonrpc_envelope_and_notification(self):
        body = codex_resp(win(100, 300, SHORT_RESET), win(10, 10080, WEEK_RESET))
        for doc in (
            {"id": 3, "result": body},
            {
                "method": "account/rateLimits/updated",
                "params": {"rateLimits": body["rateLimits"]},
            },
        ):
            with self.subTest(keys=list(doc)):
                out = parse_usage(json.dumps(doc), NOW)
                self.assertEqual(out["remaining"], 9000)
                self.assertTrue(out["blocked"])

    def test_weekly_only_in_primary(self):
        body = codex_resp(win(40, 10080, WEEK_RESET), None)
        out = parse_usage(json.dumps(body), NOW)
        self.assertEqual(out["remaining"], 6000)
        self.assertFalse(out["blocked"])

    def test_prefers_codex_bucket(self):
        body = codex_resp(
            win(1, 300, SHORT_RESET), win(90, 10080, WEEK_RESET), by_id=True
        )
        body["rateLimits"] = dict(
            body["rateLimits"], secondary=win(1, 10080, WEEK_RESET)
        )
        self.assertEqual(parse_usage(json.dumps(body), NOW)["remaining"], 1000)

    def test_unknown_durations_are_rejected(self):
        body = codex_resp(win(5, None, SHORT_RESET), win(60, None, WEEK_RESET))
        with self.assertRaises(ValueError):
            parse_usage(json.dumps(body), NOW)

    def test_usage_not_allowed_blocks(self):
        body = codex_resp(
            win(10, 300, SHORT_RESET), win(10, 10080, WEEK_RESET), allowed=False
        )
        self.assertTrue(parse_usage(json.dumps(body), NOW)["blocked"])

    def test_expired_short_window_does_not_block(self):
        body = codex_resp(win(100, 300, NOW - 5), win(10, 10080, WEEK_RESET))
        self.assertFalse(parse_usage(json.dumps(body), NOW)["blocked"])

    def test_invalid(self):
        bad = [
            codex_resp(None, None),
            codex_resp(win(10, 300, SHORT_RESET), None),
            codex_resp(win(10, 300, SHORT_RESET), win(10, 10080, None)),
            codex_resp(win(10, 300, SHORT_RESET), win(10, 10080, NOW - 1)),
            codex_resp(win(10, 300, SHORT_RESET), win("10", 10080, WEEK_RESET)),
            codex_resp(win(10, 300, SHORT_RESET), {"windowDurationMins": 10080}),
            codex_resp(win(10, "300", SHORT_RESET), win(10, 10080, WEEK_RESET)),
            {"result": {"rateLimits": None}},
            {"result": "oops"},
        ]
        for doc in bad:
            with self.subTest(doc=str(doc)[:80]), self.assertRaises(ValueError):
                parse_usage(json.dumps(doc), NOW)


class SandboxTests(unittest.TestCase):
    def test_no_file_process_or_env_access(self):
        raw = claude(
            {"used_percentage": 5, "resets_at": WEEK_RESET},
            {"used_percentage": 5, "resets_at": SHORT_RESET},
        )
        craw = json.dumps(
            codex_resp(win(1, 300, SHORT_RESET), win(2, 10080, WEEK_RESET))
        )
        boom = mock.Mock(side_effect=AssertionError("forbidden access"))
        with (
            mock.patch.object(builtins, "open", boom),
            mock.patch.object(os, "open", boom),
            mock.patch.object(os, "getenv", boom),
            mock.patch.object(os, "system", boom),
            mock.patch.object(subprocess, "Popen", boom),
            mock.patch.object(subprocess, "run", boom),
        ):
            parse_usage(raw, NOW)
            parse_usage(craw, NOW)
        boom.assert_not_called()


if __name__ == "__main__":
    unittest.main()
