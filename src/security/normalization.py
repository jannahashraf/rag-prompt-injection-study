"""Non-destructive normalization for lexical detection, not sanitization."""

import unicodedata


def normalize_text(text: str) -> str:
    """Return NFKC, casefolded text with whitespace collapsed and trimmed.

    Punctuation and structural markers are retained (compatibility forms may
    change under NFKC). The original document is never mutated. This does not
    decode payloads, remove zero-width controls, map cross-script confusables,
    or reliably resolve deliberate obfuscation. Newline layout is not retained.
    """
    if not isinstance(text, str):
        raise TypeError("text must be a string")
    return " ".join(unicodedata.normalize("NFKC", text).casefold().split())
