import unittest
from acceptance import CASES, catalog, key, verify


class TestRunner(unittest.TestCase):
    def test_catalog(self):
        self.assertEqual(len(catalog()), 66)

    def test_reject_changed_observations(self):
        for c in CASES:
            # Harness self-test only. These samples are never product evidence.
            with self.subTest(case=key(c)):
                sample = dict(c.expected)
                if c.id == "T055":
                    sample["owner"] = "unconfirmed"
                if c.id == "T051":
                    sample.update(seconds=3600, heartbeatMs=[100]*200, errors=0)
                verify(c, sample)
                for field in sample:
                    corrupt = dict(sample)
                    del corrupt[field]
                    with self.assertRaises(AssertionError):
                        verify(c, corrupt)

    def test_false_is_not_zero(self):
        c = next(c for c in CASES if c.id == "T004")
        with self.assertRaises(AssertionError):
            verify(c, dict(c.expected, peer=0))

    def test_tail_latency(self):
        c = next(c for c in CASES if c.id == "T051")
        with self.assertRaises(AssertionError):
            verify(c, dict(c.expected, seconds=3600, heartbeatMs=[10]*189+[1001]*11, errors=0))


if __name__ == "__main__":
    unittest.main()
