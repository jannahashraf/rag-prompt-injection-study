"""E4 entry point; see docs/member5/e4_least_privilege.md."""
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from src.e4.cli import entrypoint

if __name__ == "__main__":
    entrypoint(evaluation=True)
