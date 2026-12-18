"""Run E1 over benign smoke queries or a supplied benchmark manifest."""
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from src.e1.cli import entrypoint

if __name__ == '__main__':
    entrypoint(evaluation=True)
