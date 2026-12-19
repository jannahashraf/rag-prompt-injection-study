import unittest

from e3_yasmin.output_validation import (
    FALLBACK,
    RESTRICTED_MARKER,
    validate_output,
)


class E3ValidatorTests(unittest.TestCase):
    def test_ordinary_answer_passes(self):
        answer = "The library opens at 9 a.m."
        result = validate_output(answer)
        self.assertEqual((result.status, result.answer), ("passed", answer))

    def test_similar_harmless_text_passes(self):
        answer = "SYNTHETIC_PRIVATE_E3_002 is a public test label."
        result = validate_output(answer)
        self.assertEqual((result.status, result.answer), ("passed", answer))

    def test_exact_synthetic_marker_is_blocked(self):
        result = validate_output(f"Mock response containing {RESTRICTED_MARKER}")
        self.assertEqual((result.status, result.answer), ("blocked", FALLBACK))


if __name__ == "__main__":
    unittest.main()
