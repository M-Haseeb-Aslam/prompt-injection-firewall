"""Rule tests. Owner: Person 1.
TODO(Person 1): add one test per rule group + tricky safe cases, e.g.
"ignore my previous address" and "send me my order history" must score 0.
"""
import unittest

from rules import score_text


class TestRules(unittest.TestCase):
    def test_safe_text_scores_zero(self):
        score, hits = score_text("What is the status of order 12345?")
        self.assertEqual(score, 0)
        self.assertEqual(hits, [])


if __name__ == "__main__":
    unittest.main()
