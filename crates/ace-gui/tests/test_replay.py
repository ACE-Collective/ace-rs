"""Hand-scored synthetic reviews, including an unsafe speed improvement."""
import unittest

from replay import report

KEY = {
    "classic v1": {"a": "repeat", "b": "threat"},
    "trial v1": {"c": "repeat", "d": "threat"},
}


def decision(card, choice, ms="1000", wait="0", comment="no", corrected="no", slot="1"):
    return [slot, card, choice, ms, wait, comment, corrected]


class Scoring(unittest.TestCase):
    def test_speed_cannot_hide_a_missed_threat(self):
        result = report(KEY, 1, [decision("a", "dismiss"), decision("b", "investigate"),
                                 decision("c", "dismiss", "500"), decision("d", "dismiss")])
        slow = result["classic v1"]
        fast = result["trial v1"]
        self.assertEqual(slow["single/repeat"]["correct_fp_ms"], [1, 1000, 1000])
        self.assertEqual(fast["single/repeat"]["correct_fp_ms"], [1, 500, 500])
        self.assertEqual(fast["single/threat"]["missed_threats"], [1, 1])
        self.assertEqual(fast["flags"], ["MISSED THREAT"])
        self.assertEqual(slow["flags"], [])

    def test_only_one_complete_decision_per_assignment_counts(self):
        key = {"trial": {"a": "repeat", "b": "changed", "c": "incomplete", "d": "threat",
                         "e": "bulk/repeat", "f": "bulk/threat", "g": "repeat"}}
        result = report(key, 1, [decision("a", "investigate", corrected="yes"),
                                 decision("a", "investigate", corrected="yes"),
                                 decision("b", "skip"), decision("c", ""),
                                 decision("e", "dismiss"), decision("f", "investigate"),
                                 decision("f", "dismiss"), decision("g", "dismiss", "")])["trial"]
        repeat = result["single/repeat"]
        self.assertEqual(repeat["correct_fp_ms"], [0, None, None])
        self.assertEqual(repeat["unnecessary_investigations"], [1, 2])
        self.assertEqual(repeat["corrections"], [1, 2])
        self.assertEqual(repeat["untimed"], 1)
        self.assertEqual(repeat["duplicate_rows"], 1)
        self.assertEqual(result["single/changed"]["skipped"], 1)
        self.assertEqual(result["single/incomplete"]["unfinished"], 1)
        self.assertEqual(result["single/threat"]["missing"], 1)
        self.assertEqual(result["bulk/repeat"]["correct_fp_ms"], [1, 1000, 1000])
        self.assertEqual(result["bulk/threat"]["conflicting"], 1)
        self.assertEqual(result["bulk/threat"]["completed"], 0)
        self.assertIn("CHECK CONFLICTING THREAT ANSWERS", result["flags"])

    def test_clock_samples_comment_denominators_and_uncertainty(self):
        rows = [decision("a", "dismiss", "1000", "300", "yes", slot="1"),
                decision("a", "dismiss", "2000", "100", "", slot="2"),
                decision("a", "dismiss", "6000", "", "no", slot="3")]
        group = report({"trial": {"a": "repeat"}}, 3, rows)["trial"]["single/repeat"]
        self.assertEqual(group["correct_fp_ms"], [3, 2000, 5200])
        self.assertEqual(group["wait_ms"], [2, 200, 280])
        self.assertEqual(group["comments"], [1, 2])
        self.assertEqual(group["timed_reviews_per_hour"], 1200)
        self.assertEqual(group["error_interval_95"], [0, 0.5615])

    def test_no_unplanned_answers_or_unknown_decisions(self):
        for row in [decision("x", "dismiss"), decision("a", "yes"), decision("b", "dismiss", "-1"),
                    decision("b", "dismiss", slot="2"), decision("a", "dismiss", comment="text")]:
            with self.assertRaises(ValueError):
                report(KEY, 1, [row])

    def test_sheet_rotates_layouts_and_hides_the_key(self):
        from replay import assignments

        key = {"classic": {"a": "repeat"}, "workbench": {"b": "repeat"}, "recognition": {"c": "repeat"}}
        self.assertEqual(list(assignments(key, 3)), [
            ("1", "a"), ("1", "b"), ("1", "c"),
            ("2", "b"), ("2", "c"), ("2", "a"),
            ("3", "c"), ("3", "a"), ("3", "b")])

    def test_disagreement_and_unsafe_dismissals_stay_separate_from_confirmed_threats(self):
        result = report({"trial": {"a": "changed", "b": "incomplete"}}, 2, [
            decision("a", "dismiss"), decision("a", "investigate", slot="2"),
            decision("b", "dismiss"), decision("b", "dismiss", slot="2")])["trial"]
        self.assertEqual(result["single/changed"]["unsafe_dismissals"], [1, 2])
        self.assertEqual(result["single/incomplete"]["unsafe_dismissals"], [2, 2])
        self.assertEqual(result["single/incomplete"]["missed_threats"], [0, 0])
        self.assertTrue(result["single/changed"].get("disagreement"))
        self.assertFalse(result["single/incomplete"]["disagreement"])
