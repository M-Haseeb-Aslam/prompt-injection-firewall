"""Contract tests - these must always pass. Owner: Person 1.
TODO(Person 1): add behaviour tests (attacks blocked, tricky safe allowed).
"""
import unittest

from scanner import scan_document, scan_text


class TestContract(unittest.TestCase):
    def test_result_shape(self):
        result = scan_text("What is the status of order 12345?")
        for key in ["decision", "score", "threats", "sanitized", "latency_ms"]:
            self.assertIn(key, result)
        self.assertIn(result["decision"], ["ALLOW", "BLOCK", "QUARANTINE"])

    def test_empty_input(self):
        self.assertEqual(scan_text("")["decision"], "ALLOW")

    def test_document_returns_one_result_per_chunk(self):
        results = scan_document(["chunk one", "chunk two"])
        self.assertEqual(len(results), 2)


if __name__ == "__main__":
    unittest.main()
