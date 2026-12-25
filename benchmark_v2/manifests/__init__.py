"""Deterministic identities; no timestamps or self-referential digest fields."""
import hashlib
import json
from pathlib import Path


def canonical_bytes(value):
    """UTF-8, sorted object keys, compact separators; array order is meaningful.

    This is a project serialization contract, not RFC 8785. Reject non-JSON
    values and non-string keys rather than silently coercing them.
    """
    def check(item):
        if type(item) is dict:
            if any(type(key) is not str for key in item):
                raise ValueError("JSON object keys must be strings")
            for child in item.values():
                check(child)
        elif type(item) is list:
            for child in item:
                check(child)
        elif item is not None and type(item) not in (str, int, float, bool):
            raise ValueError("Unsupported JSON value")
    check(value)
    return json.dumps(value, sort_keys=True, separators=(",", ":"),
                      ensure_ascii=False, allow_nan=False).encode("utf-8")


def digest(value):
    return hashlib.sha256(canonical_bytes(value)).hexdigest()


def file_digest(path):
    hasher = hashlib.sha256()
    with Path(path).open("rb") as stream:
        for block in iter(lambda: stream.read(1024 * 1024), b""):
            hasher.update(block)
    return hasher.hexdigest()


def write_manifest(path, manifest):
    """Write precisely the bytes whose digest is returned, without a newline."""
    from benchmark_v2.validation import validate_record
    errors = validate_record("manifest", manifest)
    if errors:
        raise ValueError(errors)
    payload = canonical_bytes(manifest)
    Path(path).write_bytes(payload)
    return hashlib.sha256(payload).hexdigest()


def verify_artifacts(manifest, root):
    """Check file digests within an explicit artifact root, rejecting escapes.

    Record counts are checked by bundle validation, not inferred from bytes.
    """
    from benchmark_v2.validation import validate_record
    errors = validate_record("manifest", manifest)
    if errors:
        return errors
    root = Path(root).resolve()
    for artifact in manifest["artifacts"]:
        relative = Path(artifact["path"])
        path = (root / relative).resolve()
        if relative.is_absolute() or ".." in relative.parts or not path.is_relative_to(root):
            errors.append(f"unsafe artifact path: {relative}")
            continue
        try:
            if file_digest(path) != artifact["sha256"]:
                errors.append(f"artifact digest mismatch: {relative}")
        except OSError as exc:
            errors.append(f"unreadable artifact: {relative}: {exc}")
    return errors
