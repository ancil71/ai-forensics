"""
forensics/config.py
===================
Configuration loader for the AI-Based Digital Forensics project.

Loads a YAML config file, validates required keys (PRD §5.3), and
exposes a stable ``config_hash()`` for reproducibility tagging of
every analysis run (PRD §4.3).

Usage::

    from forensics.config import load_config, config_hash

    cfg = load_config("configs/default.yaml")
    h   = config_hash(cfg)

Design decisions (recorded per PRD §0, rule 4):
- All paths stored in config are **relative to the repository root**
  so that the package is portable (no hard-coded absolute paths).
- ``config_hash()`` sorts keys before hashing so key-ordering
  differences in YAML do not produce different hashes.
- Any missing required key raises ``ConfigError`` immediately rather
  than propagating a cryptic KeyError later in the pipeline.
"""

from __future__ import annotations

import hashlib
import json
import logging
import os
from pathlib import Path
from typing import Any

import yaml

logger = logging.getLogger(__name__)

# ---------------------------------------------------------------------------
# Required top-level keys and the nested keys that must exist under each.
# Extend this table as new phases add mandatory settings.
# ---------------------------------------------------------------------------
_REQUIRED: dict[str, list[str]] = {
    "seed": [],
    "paths": ["raw_data", "synthetic", "cases", "models", "outputs", "db", "schema_sql"],
    "embedder": ["type", "model_name", "embedding_dim"],
    "window": ["size", "stride"],
    "split": ["ratios"],
    "threshold": ["method", "percentile"],
    "correlation": ["max_gap_s", "link_weights"],
    "incident": ["max_gap_s"],
    "risk": ["weights"],
    "confidence": ["weights"],
    "web": ["host", "debug"],
}


class ConfigError(ValueError):
    """Raised when a required configuration key is absent or invalid."""


def load_config(path: str | Path) -> dict[str, Any]:
    """Load and validate a YAML configuration file.

    Parameters
    ----------
    path:
        Path to the YAML file (absolute or relative to the current working
        directory).  Typically ``configs/default.yaml``.

    Returns
    -------
    dict
        Parsed and validated configuration dictionary.

    Raises
    ------
    FileNotFoundError
        If *path* does not exist.
    ConfigError
        If a required key is missing or ``seed`` is not an integer.
    """
    config_path = Path(path)
    if not config_path.exists():
        raise FileNotFoundError(f"Config file not found: {config_path.resolve()}")

    with config_path.open("r", encoding="utf-8") as fh:
        cfg: dict[str, Any] = yaml.safe_load(fh) or {}

    logger.debug("Loaded config from %s", config_path.resolve())
    _validate(cfg)
    return cfg


def _validate(cfg: dict[str, Any]) -> None:
    """Validate that all required keys and sub-keys are present.

    Also enforces that ``seed`` is an integer (PRD §4.2 – 'all randomness
    seeded from config').
    """
    for top_key, sub_keys in _REQUIRED.items():
        if top_key not in cfg:
            raise ConfigError(
                f"Missing required config key: '{top_key}'. "
                "Check configs/default.yaml against PRD §5.3."
            )
        if sub_keys:
            section = cfg[top_key]
            if not isinstance(section, dict):
                raise ConfigError(
                    f"Config key '{top_key}' must be a mapping, got {type(section).__name__}."
                )
            for sub in sub_keys:
                if sub not in section:
                    raise ConfigError(
                        f"Missing required config sub-key: '{top_key}.{sub}'. "
                        "Check configs/default.yaml against PRD §5.3."
                    )

    if not isinstance(cfg["seed"], int):
        raise ConfigError(
            f"Config 'seed' must be an integer, got {type(cfg['seed']).__name__} "
            f"(value: {cfg['seed']!r})."
        )

    # Embedder type must be one of the supported options
    embedder_type = cfg["embedder"]["type"]
    if embedder_type not in {"sbert", "hash"}:
        raise ConfigError(
            f"embedder.type must be 'sbert' or 'hash', got {embedder_type!r}."
        )

    # Split ratios must sum to 1.0 (within floating-point tolerance)
    ratios = cfg["split"]["ratios"]
    total = sum(ratios.values())
    if abs(total - 1.0) > 1e-6:
        raise ConfigError(
            f"split.ratios must sum to 1.0, got {total:.6f}. "
            "Current values: {ratios}."
        )

    logger.debug("Config validation passed.")


def config_hash(cfg: dict[str, Any]) -> str:
    """Compute a stable SHA-256 hex digest over the configuration.

    Keys are sorted before serialisation so that YAML key-ordering
    differences do not produce different hashes (PRD §4.3 – every
    analysis result stores ``config_hash``).

    Parameters
    ----------
    cfg:
        Validated configuration dictionary (returned by :func:`load_config`).

    Returns
    -------
    str
        First 16 hex characters of the SHA-256 digest (64-bit prefix,
        collision probability negligible for our scale).
    """
    canonical = json.dumps(cfg, sort_keys=True, default=str)
    digest = hashlib.sha256(canonical.encode("utf-8")).hexdigest()
    return digest[:16]


def resolve_path(cfg: dict[str, Any], key: str, base: str | Path | None = None) -> Path:
    """Resolve a path from ``cfg['paths']`` relative to *base*.

    Parameters
    ----------
    cfg:
        Validated config dict.
    key:
        Key inside ``cfg['paths']`` (e.g. ``"outputs"``).
    base:
        Base directory.  Defaults to the current working directory so
        that paths remain portable (no hard-coded absolute roots).

    Returns
    -------
    Path
        Absolute path, created if it does not exist.
    """
    if base is None:
        base = Path(os.getcwd())
    p = Path(base) / cfg["paths"][key]
    if p.suffix:
        p.parent.mkdir(parents=True, exist_ok=True)
    else:
        p.mkdir(parents=True, exist_ok=True)
    return p
