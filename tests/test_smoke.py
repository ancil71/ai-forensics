"""
tests/test_smoke.py
===================
Phase 0 smoke tests: package importability, configuration loading,
directory creation, and static import guards.

These tests must pass on a freshly installed virtualenv before any
other phase work begins (PRD Phase 0 acceptance criteria).

All tests are designed to run fully offline (no network calls, no
SBERT model download) so they also serve as CI-friendly smoke checks.
"""

from __future__ import annotations

import ast
import hashlib
import importlib
import os
import sys
from pathlib import Path

import pytest
import yaml

# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

# Resolve repo root as the parent of the tests/ directory so tests run from
# any working directory.
REPO_ROOT = Path(__file__).resolve().parent.parent
CONFIG_PATH = REPO_ROOT / "configs" / "default.yaml"
SCHEMA_PATH = REPO_ROOT / "forensics" / "db" / "schema.sql"


# ---------------------------------------------------------------------------
# 1. Package importability
# ---------------------------------------------------------------------------

class TestPackageImports:
    """Verify the top-level package and all sub-packages can be imported."""

    def test_forensics_package(self) -> None:
        import forensics  # noqa: F401
        assert hasattr(forensics, "__version__")

    def test_config_module(self) -> None:
        from forensics.config import load_config, config_hash, ConfigError  # noqa: F401

    def test_main_module(self) -> None:
        from forensics.__main__ import build_parser, main  # noqa: F401

    @pytest.mark.parametrize("subpkg", [
        "forensics.db",
        "forensics.ingest",
        "forensics.normalize",
        "forensics.features",
        "forensics.detect",
        "forensics.detect.logdlr",
        "forensics.classify",
        "forensics.correlate",
        "forensics.reconstruct",
        "forensics.assess",
        "forensics.evaluate",
        "forensics.synth",
        "forensics.web",
    ])
    def test_sub_package_importable(self, subpkg: str) -> None:
        mod = importlib.import_module(subpkg)
        assert mod is not None


# ---------------------------------------------------------------------------
# 2. Configuration loading and validation
# ---------------------------------------------------------------------------

class TestConfigLoading:
    """Verify config.py correctly loads, validates, and hashes the default config."""

    def test_default_config_exists(self) -> None:
        assert CONFIG_PATH.exists(), (
            f"configs/default.yaml not found at {CONFIG_PATH}. "
            "Run Phase 0 setup to create it."
        )

    def test_load_config_returns_dict(self) -> None:
        from forensics.config import load_config
        cfg = load_config(CONFIG_PATH)
        assert isinstance(cfg, dict)

    def test_seed_is_42(self) -> None:
        from forensics.config import load_config
        cfg = load_config(CONFIG_PATH)
        assert cfg["seed"] == 42, (
            f"PRD §5.3 mandates seed=42, got {cfg['seed']!r}"
        )

    def test_required_top_level_keys(self) -> None:
        from forensics.config import load_config
        cfg = load_config(CONFIG_PATH)
        required = ["seed", "paths", "embedder", "window", "split",
                    "threshold", "correlation", "incident", "risk",
                    "confidence", "web"]
        for key in required:
            assert key in cfg, f"Required config key '{key}' missing"

    def test_embedder_type_valid(self) -> None:
        from forensics.config import load_config
        cfg = load_config(CONFIG_PATH)
        assert cfg["embedder"]["type"] in {"sbert", "hash"}

    def test_embedding_dim_384(self) -> None:
        from forensics.config import load_config
        cfg = load_config(CONFIG_PATH)
        assert cfg["embedder"]["embedding_dim"] == 384, (
            "SBERT all-MiniLM-L6-v2 has d_e=384 (paper §IV); config mismatch"
        )

    def test_window_size_20(self) -> None:
        from forensics.config import load_config
        cfg = load_config(CONFIG_PATH)
        assert cfg["window"]["size"] == 20, "Paper default window size is 20"

    def test_split_ratios_sum_to_one(self) -> None:
        from forensics.config import load_config
        cfg = load_config(CONFIG_PATH)
        ratios = cfg["split"]["ratios"]
        total = sum(ratios.values())
        assert abs(total - 1.0) < 1e-6, (
            f"split.ratios must sum to 1.0, got {total}"
        )

    def test_web_debug_false(self) -> None:
        """debug must default to False per PRD fix table (§2)."""
        from forensics.config import load_config
        cfg = load_config(CONFIG_PATH)
        assert cfg["web"]["debug"] is False, (
            "web.debug must be False by default (PRD §2 fix table)"
        )

    def test_web_host_loopback(self) -> None:
        from forensics.config import load_config
        cfg = load_config(CONFIG_PATH)
        assert cfg["web"]["host"] == "127.0.0.1", (
            "Must bind to loopback by default (PRD §10.4)"
        )

    def test_config_hash_is_string_16_hex(self) -> None:
        from forensics.config import load_config, config_hash
        cfg = load_config(CONFIG_PATH)
        h = config_hash(cfg)
        assert isinstance(h, str)
        assert len(h) == 16
        assert all(c in "0123456789abcdef" for c in h)

    def test_config_hash_deterministic(self) -> None:
        """Same config must always produce the same hash."""
        from forensics.config import load_config, config_hash
        cfg1 = load_config(CONFIG_PATH)
        cfg2 = load_config(CONFIG_PATH)
        assert config_hash(cfg1) == config_hash(cfg2)

    def test_missing_key_raises_config_error(self) -> None:
        """A config with a missing required key must raise ConfigError."""
        from forensics.config import _validate, ConfigError
        with pytest.raises(ConfigError, match="seed"):
            _validate({})  # empty dict – 'seed' is missing

    def test_invalid_embedder_type_raises(self) -> None:
        from forensics.config import load_config, ConfigError
        import yaml, tempfile, textwrap
        # Build a minimal valid config then corrupt embedder.type
        good = yaml.safe_load(CONFIG_PATH.read_text(encoding="utf-8"))
        good["embedder"]["type"] = "invalid_type"
        with tempfile.NamedTemporaryFile(suffix=".yaml", mode="w",
                                         delete=False, encoding="utf-8") as f:
            yaml.dump(good, f)
            tmp = f.name
        try:
            with pytest.raises(ConfigError, match="sbert.*hash"):
                load_config(tmp)
        finally:
            os.unlink(tmp)

    def test_nonexistent_config_raises_file_not_found(self) -> None:
        from forensics.config import load_config
        with pytest.raises(FileNotFoundError):
            load_config("configs/this_does_not_exist.yaml")


# ---------------------------------------------------------------------------
# 3. CLI entry point
# ---------------------------------------------------------------------------

class TestCLI:
    """Verify the CLI parser is correctly configured."""

    ALL_SUBCOMMANDS = [
        "gen-data", "ingest", "verify", "prepare", "embed",
        "train-baseline", "train-logdlr", "detect", "classify",
        "correlate", "reconstruct", "assess", "evaluate", "serve", "run-all",
    ]

    def test_build_parser_returns_parser(self) -> None:
        from forensics.__main__ import build_parser
        import argparse
        parser = build_parser()
        assert isinstance(parser, argparse.ArgumentParser)

    @pytest.mark.parametrize("cmd", ALL_SUBCOMMANDS)
    def test_subcommand_registered(self, cmd: str) -> None:
        """Every required subcommand must appear in the parser's choices."""
        from forensics.__main__ import build_parser
        parser = build_parser()
        # Walk subparser actions to find the subcommand choices
        for action in parser._subparsers._group_actions:
            if hasattr(action, "choices") and action.choices:
                assert cmd in action.choices, (
                    f"Subcommand '{cmd}' not registered in the CLI parser"
                )
                return
        pytest.fail("Could not find subparser group in the argument parser")

    def test_help_exits_zero(self) -> None:
        """``python -m forensics --help`` must exit 0."""
        from forensics.__main__ import build_parser
        parser = build_parser()
        with pytest.raises(SystemExit) as exc_info:
            parser.parse_args(["--help"])
        assert exc_info.value.code == 0

    def test_stub_subcommand_no_error(self, tmp_path: Path) -> None:
        """Calling run-all in dry-run mode with valid config must not raise."""
        from forensics.__main__ import main
        # run-all only needs --config (no --case required)
        cfg = str(CONFIG_PATH)
        # Should print pipeline stages and return without error
        main(["run-all", "--config", cfg, "--dry-run"])


# ---------------------------------------------------------------------------
# 4. Directory structure
# ---------------------------------------------------------------------------

class TestDirectoryStructure:
    """Verify that the PRD §4.1 directory tree was created."""

    REQUIRED_DIRS = [
        "configs",
        "data/raw",
        "data/synthetic",
        "data/cases",
        "forensics/db",
        "forensics/ingest",
        "forensics/normalize",
        "forensics/features",
        "forensics/detect",
        "forensics/detect/logdlr",
        "forensics/classify",
        "forensics/correlate",
        "forensics/reconstruct",
        "forensics/assess",
        "forensics/evaluate",
        "forensics/synth",
        "forensics/web",
        "models",
        "outputs",
        "tests",
        "docs",
    ]

    @pytest.mark.parametrize("rel_dir", REQUIRED_DIRS)
    def test_directory_exists(self, rel_dir: str) -> None:
        p = REPO_ROOT / rel_dir
        assert p.is_dir(), f"Required directory missing: {rel_dir}"

    REQUIRED_FILES = [
        "forensics/__init__.py",
        "forensics/__main__.py",
        "forensics/config.py",
        "forensics/db/__init__.py",
        "forensics/db/schema.sql",
        "forensics/ingest/__init__.py",
        "forensics/normalize/__init__.py",
        "forensics/features/__init__.py",
        "forensics/detect/__init__.py",
        "forensics/detect/logdlr/__init__.py",
        "forensics/classify/__init__.py",
        "forensics/correlate/__init__.py",
        "forensics/reconstruct/__init__.py",
        "forensics/assess/__init__.py",
        "forensics/evaluate/__init__.py",
        "forensics/synth/__init__.py",
        "forensics/web/__init__.py",
        "configs/default.yaml",
        "configs/model_cpu_small.yaml",
        "configs/model_paper.yaml",
        "pyproject.toml",
    ]

    @pytest.mark.parametrize("rel_file", REQUIRED_FILES)
    def test_file_exists(self, rel_file: str) -> None:
        p = REPO_ROOT / rel_file
        assert p.is_file(), f"Required file missing: {rel_file}"


# ---------------------------------------------------------------------------
# 5. DB schema smoke check
# ---------------------------------------------------------------------------

class TestDBSchema:
    """Verify the SQLite schema can be applied to a fresh in-memory DB."""

    def test_schema_file_exists(self) -> None:
        assert SCHEMA_PATH.is_file(), "forensics/db/schema.sql not found"

    def test_schema_applies_without_error(self) -> None:
        """Apply schema to an in-memory SQLite DB – must not raise."""
        import sqlite3
        sql = SCHEMA_PATH.read_text(encoding="utf-8")
        conn = sqlite3.connect(":memory:")
        conn.executescript(sql)
        conn.close()

    def test_required_tables_exist(self) -> None:
        """All tables from PRD §5.2 must be present in schema.sql."""
        import sqlite3
        sql = SCHEMA_PATH.read_text(encoding="utf-8")
        conn = sqlite3.connect(":memory:")
        conn.executescript(sql)
        cur = conn.execute(
            "SELECT name FROM sqlite_master WHERE type='table' ORDER BY name;"
        )
        tables = {row[0] for row in cur.fetchall()}
        conn.close()

        expected = {
            "log_source", "log_event", "log_sequence", "sequence_event",
            "model_registry", "anomaly_analysis", "event_classification",
            "correlation_link", "incident", "incident_event", "incident_asset",
            "investigator_review", "app_user", "audit_log",
        }
        missing = expected - tables
        assert not missing, f"Tables missing from schema: {missing}"


# ---------------------------------------------------------------------------
# 6. Static import guard: detectors/correlators must not import ground truth
# ---------------------------------------------------------------------------

class TestGroundTruthIsolation:
    """
    PRD §4.4 / Phase 1 acceptance criterion:
    'Test confirms detectors never import or read ground_truth.json
    (static check or path guard).'

    We implement this as a static AST scan of all .py files under
    forensics/detect/, forensics/classify/, and forensics/correlate/
    to ensure none reference 'ground_truth' as a string literal or
    identifier.
    """

    PROTECTED_PKGS = ["forensics/detect", "forensics/classify", "forensics/correlate"]
    FORBIDDEN_PATTERN = "ground_truth"

    def _scan_file(self, path: Path) -> list[str]:
        """Return list of violations found in *path*."""
        violations: list[str] = []
        source = path.read_text(encoding="utf-8", errors="replace")
        try:
            tree = ast.parse(source, filename=str(path))
        except SyntaxError:
            return []  # will be caught by ruff/pytest

        for node in ast.walk(tree):
            # Check string literals
            if isinstance(node, ast.Constant) and isinstance(node.value, str):
                if self.FORBIDDEN_PATTERN in node.value:
                    violations.append(
                        f"{path}:{node.lineno}: string literal contains "
                        f"'{self.FORBIDDEN_PATTERN}'"
                    )
            # Check identifiers / attribute names
            elif isinstance(node, ast.Name) and self.FORBIDDEN_PATTERN in node.id:
                violations.append(
                    f"{path}:{node.lineno}: identifier '{node.id}' references "
                    f"'{self.FORBIDDEN_PATTERN}'"
                )
        return violations

    def test_no_ground_truth_reference_in_protected_packages(self) -> None:
        all_violations: list[str] = []
        for pkg_rel in self.PROTECTED_PKGS:
            pkg_path = REPO_ROOT / pkg_rel
            if not pkg_path.is_dir():
                continue
            for py_file in pkg_path.rglob("*.py"):
                all_violations.extend(self._scan_file(py_file))

        assert not all_violations, (
            "Forbidden 'ground_truth' reference found in detector/classifier/correlator code "
            "(PRD §4.4 – ground truth must not be read by detectors or correlators):\n"
            + "\n".join(all_violations)
        )
