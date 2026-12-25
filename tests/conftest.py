"""
tests/conftest.py
=================
Shared pytest fixtures and path configuration for the AI forensics test suite.

Adds the ai-forensics repository root to sys.path so that `import forensics`
works regardless of where pytest is invoked from.
"""

from __future__ import annotations

import sys
from pathlib import Path

# Repository root = parent of the tests/ directory
REPO_ROOT = Path(__file__).resolve().parent.parent

# Ensure the package is importable even without `pip install -e .`
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))
