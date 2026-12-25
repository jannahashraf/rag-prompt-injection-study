"""Usage: python -m benchmark_v2.validation bundle.json [--release]."""
import argparse
import json
from pathlib import Path
from benchmark_v2.validation import validate_bundle


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("bundle", type=Path)
    parser.add_argument("--sources", type=Path,
                        default=Path(__file__).resolve().parents[1] / "configs/sources.lock.json")
    parser.add_argument("--release", action="store_true")
    parser.add_argument("--cohort", choices=("independent", "diagnostic"), default="independent")
    args = parser.parse_args()
    try:
        def unique(pairs):
            result = {}
            for key, value in pairs:
                if key in result:
                    raise ValueError(f"duplicate JSON key: {key}")
                result[key] = value
            return result
        def read(path):
            return json.loads(path.read_text(encoding="utf-8"), object_pairs_hook=unique)
        errors = validate_bundle(read(args.bundle), read(args.sources), release=args.release, cohort=args.cohort)
    except (OSError, ValueError) as exc:
        errors = [str(exc)]
    print(json.dumps({"valid": not errors, "release": args.release, "errors": errors}, indent=2))
    return 1 if errors else 0


if __name__ == "__main__":
    raise SystemExit(main())
