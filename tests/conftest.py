"""Shared pytest fixtures and path setup."""

import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
RULES_DIR = REPO_ROOT / "rules"
FIXTURES_DIR = Path(__file__).resolve().parent / "fixtures"

# Make `tools/` importable without installing the project.
sys.path.insert(0, str(REPO_ROOT))
