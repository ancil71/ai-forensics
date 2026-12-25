"""
forensics.reconstruct.stages – Attack stage taxonomy and assignment.

PRD §8:
Map events to ordered attack stages using event_type and rule hits.

Stage taxonomy (ATT&CK/kill-chain inspired):
    0: initial_access      – credential attacks, phishing, vulnerability probes
    1: account_compromise  – successful auth after failures, new session established
    2: privilege_escalation – sudo to root, token elevation, admin group changes
    3: discovery           – whoami, net user, systeminfo, directory enumeration
    4: collection          – sensitive path access, large data reads, file staging
    5: exfiltration        – large data transfer to external IPs, external connections
    6: defense_evasion     – log clearing, shadow copy deletion, process masquerading
    -1: unclassified       – no matching stage; stored as 'unclassified'

Stage order is derived from timestamps PLUS stage rank (PRD §8 constraint).

CRITICAL FORENSIC REQUIREMENT (PRD §1.3):
Stage assignments are probable interpretations, not verified facts.
"""

from __future__ import annotations

from typing import Any, Dict, List, Optional, Tuple

STAGE_TAXONOMY: List[Dict[str, Any]] = [
    {
        "name": "initial_access",
        "rank": 0,
        "event_types": {"AUTH_FAILURE", "LOGIN_FAILURE", "EXPLOIT_ATTEMPT", "PROBE"},
        "rule_ids": {"AUTH_FAIL_BURST", "EXTERNAL_IP_CONN", "WEB_ATTACK_PROBE"},
        "keywords": ["failed password", "invalid user", "exploit", "scan", "probe"],
    },
    {
        "name": "account_compromise",
        "rank": 1,
        "event_types": {"AUTH_SUCCESS", "LOGIN_SUCCESS"},
        "rule_ids": {"AUTH_FAIL_THEN_SUCCESS", "NEW_SOURCE_IP"},
        "keywords": ["session opened", "accepted password", "logon", "4624"],
    },
    {
        "name": "privilege_escalation",
        "rank": 2,
        "event_types": {"USER_PRIV_CHANGE"},
        "rule_ids": {"PRIV_ESCALATION"},
        "keywords": ["sudo", "runas", "elevation", "admin", "root", "wheel"],
    },
    {
        "name": "discovery",
        "rank": 3,
        "event_types": {"COMMAND_EXEC"},
        "rule_ids": {"DISCOVERY_COMMAND"},
        "keywords": ["whoami", "net user", "systeminfo", "ipconfig", "ifconfig", "id", "ls -", "dir /"],
    },
    {
        "name": "collection",
        "rank": 4,
        "event_types": {"FILE_ACCESS", "DB_QUERY"},
        "rule_ids": {"SENSITIVE_PATH_ACCESS"},
        "keywords": ["shadow", "passwd", "ntds", "sam ", "credit", "customer", "finance"],
    },
    {
        "name": "exfiltration",
        "rank": 5,
        "event_types": {"DATA_EXFIL", "NETWORK_CONN"},
        "rule_ids": {"LARGE_DATA_TRANSFER", "EXTERNAL_IP_CONN"},
        "keywords": ["scp", "curl", "wget", "ftp", "rsync", "upload", "exfil"],
    },
    {
        "name": "defense_evasion",
        "rank": 6,
        "event_types": {"LOG_CLEAR", "PROCESS_MASQ"},
        "rule_ids": {"LOG_FILE_CLEARING"},
        "keywords": ["wevtutil", "clearev", "shred", "vssadmin", "history -c", "del /f /q"],
    },
]

STAGE_ORDER = {s["name"]: s["rank"] for s in STAGE_TAXONOMY}
STAGE_NAMES = [s["name"] for s in STAGE_TAXONOMY]


def assign_stage(event: Dict[str, Any], rule_hits: Optional[List[str]] = None) -> str:
    """
    Assign the best-matching attack stage to an event.

    Priority:
    1. event_type exact match (highest confidence)
    2. rule_id match (medium confidence)
    3. keyword substring match in raw_log / clean_message

    If nothing matches, returns 'unclassified'.
    """
    rule_ids_fired = set(rule_hits or [])
    event_type = str(event.get("event_type") or "").upper()
    raw = (str(event.get("raw_log") or "") + " " + str(event.get("clean_message") or "")).lower()

    best_stage = "unclassified"
    best_priority = (-1, -1)   # (priority_level, rank) — lower is higher priority

    for stage in STAGE_TAXONOMY:
        priority_level = 3  # default: no match

        if event_type in stage["event_types"]:
            priority_level = 0
        elif rule_ids_fired & stage["rule_ids"]:
            priority_level = 1
        else:
            if any(kw in raw for kw in stage["keywords"]):
                priority_level = 2

        if priority_level < 3:
            candidate = (priority_level, stage["rank"])
            if best_priority == (-1, -1) or candidate < best_priority:
                best_priority = candidate
                best_stage = stage["name"]

    return best_stage


def get_stage_rank(stage_name: str) -> int:
    """Return numeric stage rank, or 99 for unclassified."""
    return STAGE_ORDER.get(stage_name, 99)


def detect_evidence_gaps(stage_sequence: List[str]) -> List[str]:
    """
    Identify missing expected stages between the first and last observed stage.
    Only reports gaps within the observed range, not hypothetical extensions.
    """
    observed = {s for s in stage_sequence if s != "unclassified"}
    if not observed:
        return []

    ranks_observed = sorted({STAGE_ORDER[s] for s in observed if s in STAGE_ORDER})
    if len(ranks_observed) < 2:
        return []

    min_rank, max_rank = ranks_observed[0], ranks_observed[-1]
    expected_ranks = set(range(min_rank, max_rank + 1))
    missing_ranks = expected_ranks - set(ranks_observed)

    return [STAGE_NAMES[r] for r in sorted(missing_ranks) if r < len(STAGE_NAMES)]
