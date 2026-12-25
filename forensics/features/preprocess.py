"""
forensics/features/preprocess.py
================================
LogDLR message preprocessing (PRD Phase 3, task 1).

Specifications:
- Take the message/content field.
- Lowercase.
- Strip all non-alphabetic characters.
- Collapse whitespace into single spaces.
- No system-specific regexes (LogDLR domain-general approach).
"""

from __future__ import annotations

import re

NON_ALPHA_RE = re.compile(r"[^a-zA-Z]+")


def clean_message(msg: str | None) -> str:
    """
    Apply LogDLR preprocessing to a log message.

    Parameters
    ----------
    msg : str or None
        Raw content/message string from log event.

    Returns
    -------
    str
        Lowercased, non-alphabetic stripped, single-spaced string.
    """
    if not msg:
        return ""
    return NON_ALPHA_RE.sub(" ", msg.lower()).strip()
