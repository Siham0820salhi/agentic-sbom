"""Makes the shared test modules (`helpers.py`, `fakes.py`) importable from every
sub-directory of tests/, whatever the file pytest collects first."""
import sys
from pathlib import Path

TESTS_DIR = str(Path(__file__).resolve().parent)
if TESTS_DIR not in sys.path:
    sys.path.insert(0, TESTS_DIR)
