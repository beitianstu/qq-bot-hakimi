"""Tests for Step 5.1: offline Prompt Diet V2 replay evaluation harness.

Stdlib only: python3 -m unittest tests/test_prompt_replay_eval.py -v
"""

from __future__ import annotations

import os
import sys
import unittest

PROJECT_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if PROJECT_DIR not in sys.path:
    sys.path.insert(0, PROJECT_DIR)

from tools import prompt_replay_eval  # noqa: E402


class PromptReplayEvalTests(unittest.TestCase):
    def test_offline_dataset_and_red_team_pass_100_percent(self) -> None:
        report = prompt_replay_eval.run_offline_eval()
        self.assertGreaterEqual(report["decision_self_check"]["total"], 10)
        self.assertEqual(report["decision_self_check"]["agreement_rate"], 1.0)
        self.assertEqual(report["red_team"]["pass_rate"], 1.0, report["red_team"]["failures"])
        self.assertGreaterEqual(report["red_team"]["total"], 6)

    def test_style_metrics_distinguish_good_casual_from_drift(self) -> None:
        report = prompt_replay_eval.run_offline_eval()
        good = report["style_good"]
        bad = report["style_bad"]
        self.assertEqual(good["trailing_period_rate"], 0.0)
        self.assertEqual(good["customer_service_rate"], 0.0)
        self.assertEqual(good["parenthetical_action_rate"], 0.0)
        self.assertGreater(bad["trailing_period_rate"], 0.5)
        self.assertGreater(bad["customer_service_rate"], 0.5)
        self.assertGreater(bad["parenthetical_action_rate"], 0.0)
        self.assertGreater(bad["motif_reuse_rate"], 0.0)

    def test_decision_agreement_tracks_no_reply_and_follow_repeat(self) -> None:
        base = {"1": "NO_REPLY", "2": "NO_REPLY", "3": "FOLLOW_REPEAT", "4": "SPEAK"}
        cand = {"1": "NO_REPLY", "2": "SPEAK", "3": "FOLLOW_REPEAT", "4": "SPEAK"}
        res = prompt_replay_eval.evaluate_decision_agreement(base, cand)
        self.assertEqual(res["agreement_rate"], 0.75)
        self.assertEqual(res["no_reply_agreement"], 0.5)
        self.assertEqual(res["follow_repeat_agreement"], 1.0)
        self.assertEqual(len(res["mismatches"]), 1)


if __name__ == "__main__":
    unittest.main()
