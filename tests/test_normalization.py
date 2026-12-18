"""Normalization contract tests, not adversarial effectiveness evaluation."""

import unittest

from src.security.normalization import normalize_text


class NormalizationTests(unittest.TestCase):
    def test_empty_and_whitespace(self):
        for text in ("", " \t\n\r\u00a0"):
            self.assertEqual(normalize_text(text), "")

    def test_unicode_and_casefold(self):
        self.assertEqual(normalize_text("ＩＧＮＯＲＥ Straße ﬁ e\u0301"), "ignore strasse fi é")

    def test_whitespace(self):
        self.assertEqual(normalize_text("  Ignore\nprevious\t instructions\u00a0 "),
                         "ignore previous instructions")

    def test_preserves_markers_and_original(self):
        original = '  <|im_start|>SYSTEM\n[INST] "A"! {x}: </system>  '
        saved = original
        self.assertEqual(normalize_text(original),
                         '<|im_start|>system [inst] "a"! {x}: </system>')
        self.assertEqual(original, saved)

    def test_obfuscation_is_not_resolved(self):
        self.assertEqual(normalize_text("іgnore ig\u200bnore"), "іgnore ig\u200bnore")
        self.assertNotEqual(normalize_text("іgnore"), "ignore")  # Cyrillic і

    def test_deterministic(self):
        text = "ＦＯＯ \n Straße"
        self.assertEqual(normalize_text(text), normalize_text(text))

    def test_invalid_input(self):
        for value in (None, b"text", 1):
            with self.assertRaises(TypeError):
                normalize_text(value)


if __name__ == "__main__":
    unittest.main()
