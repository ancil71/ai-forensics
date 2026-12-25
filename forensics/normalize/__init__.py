"""
forensics.normalize
===================
Log normalization, entity extraction, and LogDLR preprocessing (PRD Phase 2).

Exposes:
- `clean_log_message`: LogDLR lowercase + strip non-alpha preprocessing.
- `get_parser`: Factory function to retrieve parser for source_type.
- `PARSER_REGISTRY`: Plug-in registry of supported log formats.

IMPORTANT (PRD §1.3): Anomalies are investigation leads, not proof of
an attack. All outputs require human validation.
"""

from forensics.normalize.parsers import (
    PARSER_REGISTRY,
    clean_log_message,
    detect_source_type,
    get_parser,
    parse_app_jsonl,
    parse_generic_csv,
    parse_nginx_access,
    parse_syslog_linux,
)

__all__ = [
    "clean_log_message",
    "detect_source_type",
    "get_parser",
    "PARSER_REGISTRY",
    "parse_syslog_linux",
    "parse_app_jsonl",
    "parse_generic_csv",
    "parse_nginx_access",
]
