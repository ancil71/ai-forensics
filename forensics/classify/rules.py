"""
forensics.classify.rules – Heuristic rule layer and benign look-alike policy.

PRD §6: Convert sequence-level scores plus event evidence into reviewable
event labels without pretending the model scored events.

Rules:
 1. AUTH_FAIL_BURST: Repeated authentication failures from one IP/user
 2. AUTH_FAIL_THEN_SUCCESS: Failed -> success login pattern from same source
 3. PRIV_ESCALATION: Privilege change / sudo to root / new admin group
 4. NEW_SOURCE_IP: First-seen source IP for a user relative to baseline
 5. OFF_HOURS_ACTIVITY: Activity outside normal business hours (Mon-Fri 08:00-18:00)
 6. SENSITIVE_PATH_ACCESS: Sensitive path access (/etc/shadow, \\finance, etc.)
 7. LARGE_DATA_TRANSFER: Large bytes transfer relative to baseline
 8. EXTERNAL_IP_CONN: Connection to external / non-RFC1918 IP
 9. LOG_FILE_CLEARING: Deletion / clearing of logs or system files
10. DISCOVERY_COMMAND: Discovery-style commands (whoami, net user, id, etc.)

Benign look-alikes are handled with explicit downgrade explanations:
 - BLA-001: Typos during business hours
 - BLA-002: Nightly backup service accounts (e.g., backup-svc)
 - BLA-003: Authorized administrator maintenance (admin_ops)
 - BLA-004: Antivirus / security engine scans (defender-svc)

CRITICAL FORENSIC REQUIREMENT (PRD §4.5):
All labels and rules are derived heuristics. An anomaly is an investigation
lead, not proof of an attack.
"""

from __future__ import annotations

import ipaddress
import json
import re
from dataclasses import asdict, dataclass
from datetime import datetime
from typing import Any, Dict, List, Optional, Set, Tuple


@dataclass
class RuleHit:
    rule_id: str
    description: str
    weight: float
    details: str
    is_high_weight: bool = False
    downgraded: bool = False
    downgrade_reason: Optional[str] = None


# Sensitive paths pattern (PRD §6)
SENSITIVE_PATH_PATTERNS = [
    re.compile(r"/etc/shadow", re.IGNORECASE),
    re.compile(r"/etc/sudoers", re.IGNORECASE),
    re.compile(r"\\finance", re.IGNORECASE),
    re.compile(r"/finance", re.IGNORECASE),
    re.compile(r"credit_cards\.csv", re.IGNORECASE),
    re.compile(r"customer_records\.db", re.IGNORECASE),
    re.compile(r"ntds\.dit", re.IGNORECASE),
    re.compile(r"\\system32\\config\\(sam|system|security)", re.IGNORECASE),
    re.compile(r"\.ssh/id_rsa", re.IGNORECASE),
    re.compile(r"credentials|passwords?\.txt", re.IGNORECASE),
]

# Discovery commands pattern (PRD §6)
DISCOVERY_COMMAND_PATTERNS = [
    re.compile(r"\b(whoami|uname\s+-a)\b", re.IGNORECASE),
    re.compile(r"\b(net\s+user|net\s+group|net\s+localgroup)\b", re.IGNORECASE),
    re.compile(r"\b(systeminfo|ipconfig|ifconfig|route\s+print)\b", re.IGNORECASE),
    re.compile(r"\b(ls\s+-la?R?|dir\s+/[sS])\b", re.IGNORECASE),
    re.compile(r"\b(wmic|tasklist|ps\s+-ef)\b", re.IGNORECASE),
]

# Log and system file clearing patterns (PRD §6)
LOG_CLEARING_PATTERNS = [
    re.compile(r"\bwevtutil\s+cl\b", re.IGNORECASE),
    re.compile(r"\bClear-EventLog\b", re.IGNORECASE),
    re.compile(r"\bhistory\s+-c\b", re.IGNORECASE),
    re.compile(r"\bshred\s+.*(/var/log/auth\.log|/var/log/syslog)", re.IGNORECASE),
    re.compile(r"\brm\s+-(?:r?f|fr)\s+.*(/var/log/|C:\\Windows\\System32\\winevt)", re.IGNORECASE),
    re.compile(r"\bvssadmin\s+delete\s+shadows\b", re.IGNORECASE),
]

# Privilege escalation patterns
PRIV_ESCALATION_PATTERNS = [
    re.compile(r"COMMAND=/(?:bin|usr/bin)/(?:bash|sh|zsh|su)", re.IGNORECASE),
    re.compile(r"session opened for user root", re.IGNORECASE),
    re.compile(r"added to (?:Administrators|sudo|wheel)", re.IGNORECASE),
    re.compile(r"Privilege Escalation", re.IGNORECASE),
    re.compile(r"elevation_type='admin'", re.IGNORECASE),
    re.compile(r"runas\s+/user:Administrator", re.IGNORECASE),
]

# Service/application outage patterns (DevOps / Cloud RCA)
SERVICE_ERROR_PATTERNS = [
    re.compile(r"\bstatus=(?:500|502|503|504)\b", re.IGNORECASE),
    re.compile(r"\b(?:OutOfMemoryError|OOMKilled|CrashLoopBackOff|deadlock|connection refused|pool exhausted|unhandled exception|fatal error|circuit breaker open)\b", re.IGNORECASE),
]

# Web attack / probe patterns
WEB_PROBE_PATTERNS = [
    re.compile(r"(?:\.\./|\.\.%2f|/\.env|/wp-login\.php|/phpmyadmin|/actuator/env|union\s+select|'\s*or\s+1\s*=\s*1|<script>)", re.IGNORECASE),
]

# High-risk business/account activity patterns (FinTech / Healthcare / SaaS)
HIGH_RISK_ACTION_PATTERNS = [
    re.compile(r"\b(?:bulk_export|wire_transfer|high_value_transfer|mfa_disabled|api_key_created|role_changed|chargeback|unauthorized_chart_access)\b", re.IGNORECASE),
]

# Real Windows Event Log critical / security patterns
WINDOWS_ERROR_PATTERNS = [
    re.compile(r"\[Level=(?:Error|Critical)\]", re.IGNORECASE),
]

WINDOWS_DEFENDER_ALERT_PATTERNS = [
    re.compile(r"\[EventID=(?:1116|1117|1118|1119|5001)\]", re.IGNORECASE),
    re.compile(r"\b(?:threat detected|has detected malware|trojan detected|ransomware detected|real-time protection has been disabled)\b", re.IGNORECASE),
]

POWERSHELL_SUSPICIOUS_PATTERNS = [
    re.compile(r"(?:-enc\b|-encodedcommand\b|FromBase64String|DownloadString|Invoke-Expression|\bIEX\s*\(|Bypass\s+-Scope)", re.IGNORECASE),
]


RFC1918_NETWORKS = [
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.168.0.0/16"),
    ipaddress.ip_network("127.0.0.0/8"),
    ipaddress.ip_network("169.254.0.0/16"),
]


def is_private_ip(ip_str: Optional[str]) -> bool:
    """Check if an IP string is a private RFC1918 or loopback address."""
    if not ip_str:
        return True
    try:
        ip = ipaddress.ip_address(ip_str.strip())
        return any(ip in net for net in RFC1918_NETWORKS)
    except ValueError:
        return True


def is_off_hours(ts_str: Optional[str]) -> bool:
    """Return True if timestamp is outside Monday-Friday 08:00 - 18:00."""
    if not ts_str:
        return False
    try:
        # Expected format: ISO 8601 e.g. 2026-10-22T14:30:00Z
        clean_ts = ts_str.replace("Z", "+00:00")
        dt = datetime.fromisoformat(clean_ts)
        # Weekday: Monday is 0, Sunday is 6
        if dt.weekday() >= 5:
            return True
        if dt.hour < 8 or dt.hour >= 18:
            return True
        return False
    except Exception:
        return False


class RuleEngine:
    """
    Evaluates forensic heuristic rules on log events with contextual state
    (sliding failure counters, user baselines, and benign look-alike allowlists).
    """

    def __init__(
        self,
        config: Optional[Dict[str, Any]] = None,
        user_baseline_ips: Optional[Dict[str, Set[str]]] = None,
    ) -> None:
        self.config = config or {}
        self.user_baseline_ips = user_baseline_ips or {}

        # Sliding window state for authentication tracking
        # Key: src_ip or user -> list of failure timestamps
        self.auth_failures: Dict[str, List[float]] = {}
        # Key: src_ip or user -> last failure timestamp
        self.last_failure_ts: Dict[str, float] = {}
        # Key: host -> list of service error timestamps
        self.service_errors: Dict[str, List[float]] = {}

    def _parse_ts_epoch(self, ts_str: Optional[str]) -> float:
        if not ts_str:
            return 0.0
        try:
            clean_ts = ts_str.replace("Z", "+00:00")
            return datetime.fromisoformat(clean_ts).timestamp()
        except Exception:
            return 0.0

    def evaluate_event(
        self,
        event: Dict[str, Any],
        recent_context: Optional[List[Dict[str, Any]]] = None,
    ) -> List[RuleHit]:
        """
        Evaluate all 10 rules on the given event dictionary.
        Returns a list of RuleHit objects that fired.
        """
        hits: List[RuleHit] = []

        event_type = str(event.get("event_type") or "").upper()
        msg_text = str(event.get("message") or "")
        raw_log = str(event.get("raw_log") or "")
        clean_msg = str(event.get("clean_message") or "")
        # Prefer parsed message text so JSON wrapper keys never cause false regex hits or ugly details
        primary_text = msg_text if msg_text else raw_log
        combined_text = f"{primary_text} {clean_msg}".strip()
        user = event.get("user")
        src_ip = event.get("src_ip")
        path = str(event.get("path") or "")
        bytes_val = event.get("bytes")
        ts_str = event.get("ts")
        ts_epoch = self._parse_ts_epoch(ts_str)

        # -------------------------------------------------------------
        # Rule 1 & 2 State Tracking (AUTH_FAIL_BURST & AUTH_FAIL_THEN_SUCCESS)
        # -------------------------------------------------------------
        is_auth_fail = event_type == "AUTH_FAILURE" or "failed password" in combined_text.lower() or "4625" in combined_text
        is_auth_success = event_type == "AUTH_SUCCESS" or "accepted password" in combined_text.lower() or "session opened" in combined_text.lower() or "4624" in combined_text

        # Purge failures older than 300s
        for key in (src_ip, user):
            if key and key in self.auth_failures:
                self.auth_failures[key] = [t for t in self.auth_failures[key] if (ts_epoch - t) <= 300.0]

        if is_auth_fail:
            for key in (src_ip, user):
                if key:
                    self.auth_failures.setdefault(key, []).append(ts_epoch)
                    self.last_failure_ts[key] = ts_epoch

            fail_count = 0
            if src_ip and src_ip in self.auth_failures:
                fail_count = max(fail_count, len(self.auth_failures[src_ip]))
            if user and user in self.auth_failures:
                fail_count = max(fail_count, len(self.auth_failures[user]))

            # Rule 1: AUTH_FAIL_BURST (>= 3 failures in window)
            if fail_count >= 3:
                hit = RuleHit(
                    rule_id="AUTH_FAIL_BURST",
                    description="Repeated authentication failures within time window",
                    weight=0.75,
                    details=f"{fail_count} authentication failures recorded within 300s for entity (user={user}, src_ip={src_ip})",
                    is_high_weight=True,
                )
                hits.append(hit)

        elif is_auth_success:
            # Rule 2: AUTH_FAIL_THEN_SUCCESS
            prior_fails = 0
            for key in (src_ip, user):
                if key and key in self.auth_failures:
                    prior_fails += len(self.auth_failures[key])

            if prior_fails >= 2:
                hits.append(
                    RuleHit(
                        rule_id="AUTH_FAIL_THEN_SUCCESS",
                        description="Successful authentication immediately following repeated failures",
                        weight=0.85,
                        details=f"Successful login following {prior_fails} failures for user={user}, src_ip={src_ip}",
                        is_high_weight=True,
                    )
                )
                # Reset failure count after success
                if src_ip and src_ip in self.auth_failures:
                    self.auth_failures[src_ip] = []
                if user and user in self.auth_failures:
                    self.auth_failures[user] = []

        # -------------------------------------------------------------
        # Rule 3: PRIV_ESCALATION
        # -------------------------------------------------------------
        is_priv_change = event_type == "USER_PRIV_CHANGE" or any(p.search(combined_text) for p in PRIV_ESCALATION_PATTERNS)
        if is_priv_change:
            hits.append(
                RuleHit(
                    rule_id="PRIV_ESCALATION",
                    description="Privilege change or root/administrator elevation",
                    weight=0.85,
                    details=f"Privilege escalation indicator detected for user={user}",
                    is_high_weight=True,
                )
            )

        # -------------------------------------------------------------
        # Rule 4: NEW_SOURCE_IP
        # -------------------------------------------------------------
        if user and src_ip and user in self.user_baseline_ips:
            known_ips = self.user_baseline_ips[user]
            if known_ips and src_ip not in known_ips:
                hits.append(
                    RuleHit(
                        rule_id="NEW_SOURCE_IP",
                        description="First-seen source IP for user account",
                        weight=0.60,
                        details=f"Source IP {src_ip} not in baseline known IPs {sorted(known_ips)[:3]} for user {user}",
                        is_high_weight=False,
                    )
                )

        # -------------------------------------------------------------
        # Rule 5: OFF_HOURS_ACTIVITY
        # -------------------------------------------------------------
        if is_off_hours(ts_str):
            hits.append(
                RuleHit(
                    rule_id="OFF_HOURS_ACTIVITY",
                    description="Activity outside standard business hours (Mon-Fri 08:00-18:00)",
                    weight=0.50,
                    details=f"Event timestamp {ts_str} falls outside standard business hours",
                    is_high_weight=False,
                )
            )

        # -------------------------------------------------------------
        # Rule 6: SENSITIVE_PATH_ACCESS
        # -------------------------------------------------------------
        is_sensitive = any(p.search(path) for p in SENSITIVE_PATH_PATTERNS) or any(p.search(combined_text) for p in SENSITIVE_PATH_PATTERNS)
        if is_sensitive:
            hits.append(
                RuleHit(
                    rule_id="SENSITIVE_PATH_ACCESS",
                    description="Access or manipulation of sensitive credential or data path",
                    weight=0.80,
                    details=f"Path or command references sensitive target: '{path or combined_text[:60]}'",
                    is_high_weight=True,
                )
            )

        # -------------------------------------------------------------
        # Rule 7: LARGE_DATA_TRANSFER
        # -------------------------------------------------------------
        if bytes_val is not None:
            try:
                b_val = float(bytes_val)
                # > 10 MB threshold (10,000,000 bytes)
                if b_val >= 10_000_000:
                    hits.append(
                        RuleHit(
                            rule_id="LARGE_DATA_TRANSFER",
                            description="High volume data transfer detected",
                            weight=0.70,
                            details=f"Transferred volume {b_val / (1024*1024):.2f} MB exceeds nominal threshold (10 MB)",
                            is_high_weight=True,
                        )
                    )
            except (ValueError, TypeError):
                pass

        # -------------------------------------------------------------
        # Rule 8: EXTERNAL_IP_CONN
        # -------------------------------------------------------------
        if src_ip and not is_private_ip(src_ip):
            hits.append(
                RuleHit(
                    rule_id="EXTERNAL_IP_CONN",
                    description="Connection involving external non-allowlisted IP address",
                    weight=0.60,
                    details=f"External source IP {src_ip} detected",
                    is_high_weight=False,
                )
            )
        dst_ip = event.get("dst_ip")
        if dst_ip and not is_private_ip(dst_ip):
            hits.append(
                RuleHit(
                    rule_id="EXTERNAL_IP_CONN",
                    description="Connection involving external non-allowlisted IP address",
                    weight=0.60,
                    details=f"External destination IP {dst_ip} detected",
                    is_high_weight=False,
                )
            )

        # -------------------------------------------------------------
        # Rule 9: LOG_FILE_CLEARING
        # -------------------------------------------------------------
        is_clearing = any(p.search(combined_text) for p in LOG_CLEARING_PATTERNS)
        if is_clearing:
            hits.append(
                RuleHit(
                    rule_id="LOG_FILE_CLEARING",
                    description="Evidence evasion: clearing or deletion of security logs or system files",
                    weight=0.90,
                    details=f"Log or backup deletion command detected: '{combined_text[:80]}'",
                    is_high_weight=True,
                )
            )

        # -------------------------------------------------------------
        # Rule 10: DISCOVERY_COMMAND
        # -------------------------------------------------------------
        is_discovery = any(p.search(combined_text) for p in DISCOVERY_COMMAND_PATTERNS) or (
            primary_text.strip().lower() in ("id", "hostname")
        )
        if is_discovery:
            hits.append(
                RuleHit(
                    rule_id="DISCOVERY_COMMAND",
                    description="Reconnaissance and host/domain discovery command executed",
                    weight=0.65,
                    details=f"Discovery utility identified in command line: '{primary_text[:70]}'",
                    is_high_weight=False,
                )
            )

        # -------------------------------------------------------------
        # Rule 11: SERVICE_ERROR_BURST / SERVICE_ERROR_EVENT (Operational Outage / RCA)
        # -------------------------------------------------------------
        host_key = str(event.get("host") or "service")
        is_srv_err = event_type == "SERVICE_ERROR" or any(p.search(combined_text) for p in SERVICE_ERROR_PATTERNS)
        if host_key in self.service_errors:
            self.service_errors[host_key] = [t for t in self.service_errors[host_key] if (ts_epoch - t) <= 300.0]
        if is_srv_err:
            self.service_errors.setdefault(host_key, []).append(ts_epoch)
            err_cnt = len(self.service_errors[host_key])
            if err_cnt >= 3:
                hits.append(
                    RuleHit(
                        rule_id="SERVICE_ERROR_BURST",
                        description="Repeated critical service errors or HTTP 5xx failures",
                        weight=0.80,
                        details=f"{err_cnt} service errors within 300s on host={host_key}",
                        is_high_weight=True,
                    )
                )
            else:
                hits.append(
                    RuleHit(
                        rule_id="SERVICE_ERROR_EVENT",
                        description="Critical service failure or HTTP 5xx error detected",
                        weight=0.60,
                        details=f"Service error on host={host_key}: '{combined_text[:70]}'",
                        is_high_weight=False,
                    )
                )

        # -------------------------------------------------------------
        # Rule 12: WEB_ATTACK_PROBE
        # -------------------------------------------------------------
        if any(p.search(combined_text) for p in WEB_PROBE_PATTERNS) or any(p.search(path) for p in WEB_PROBE_PATTERNS):
            hits.append(
                RuleHit(
                    rule_id="WEB_ATTACK_PROBE",
                    description="Web exploit probe, path traversal, or injection attempt",
                    weight=0.85,
                    details=f"Suspicious HTTP/request payload on path '{path or combined_text[:60]}'",
                    is_high_weight=True,
                )
            )

        # -------------------------------------------------------------
        # Rule 13: HIGH_RISK_ACTION (Business / Account Anomaly)
        # -------------------------------------------------------------
        if any(p.search(combined_text) for p in HIGH_RISK_ACTION_PATTERNS):
            hits.append(
                RuleHit(
                    rule_id="HIGH_RISK_ACTION",
                    description="High-risk account, financial, or bulk-export operation",
                    weight=0.80,
                    details=f"Sensitive action flagged for user={user}: '{combined_text[:70]}'",
                    is_high_weight=True,
                )
            )

        # -------------------------------------------------------------
        # Rule 14: WINDOWS_CRITICAL_ERROR / DEFENDER / POWERSHELL (Real OS Logs)
        # -------------------------------------------------------------
        is_benign_dcom = "EventID=10016" in combined_text
        if (event_type in ("WIN_ERROR", "WIN_CRITICAL") or any(p.search(combined_text) for p in WINDOWS_ERROR_PATTERNS)) and not is_benign_dcom:
            hits.append(
                RuleHit(
                    rule_id="WINDOWS_CRITICAL_ERROR",
                    description="Windows OS or application error/crash event",
                    weight=0.70,
                    details=f"Windows Error/Critical event on host={host_key}: '{primary_text[:80]}'",
                    is_high_weight=True,
                )
            )
        elif event_type == "WIN_WARNING" and not is_benign_dcom:
            hits.append(
                RuleHit(
                    rule_id="WINDOWS_WARNING_EVENT",
                    description="Windows service or PowerShell warning event",
                    weight=0.55,
                    details=f"Windows Warning on host={host_key}: '{primary_text[:80]}'",
                    is_high_weight=False,
                )
            )

        if any(p.search(combined_text) for p in WINDOWS_DEFENDER_ALERT_PATTERNS):
            hits.append(
                RuleHit(
                    rule_id="WINDOWS_DEFENDER_ALERT",
                    description="Windows Defender threat detection or protection change",
                    weight=0.90,
                    details=f"Defender security event: '{primary_text[:80]}'",
                    is_high_weight=True,
                )
            )

        if any(p.search(combined_text) for p in POWERSHELL_SUSPICIOUS_PATTERNS):
            hits.append(
                RuleHit(
                    rule_id="POWERSHELL_SUSPICIOUS",
                    description="Suspicious PowerShell execution pattern (encoded/download/bypass)",
                    weight=0.85,
                    details=f"PowerShell pattern detected: '{primary_text[:80]}'",
                    is_high_weight=True,
                )
            )

        # -------------------------------------------------------------
        # Benign Look-Alike Allowlist & Maintenance Window Policy (PRD §6)
        # -------------------------------------------------------------
        self._apply_benign_lookalike_policy(event, hits, combined_text)

        # In live 24/7 host/server mode, off-hours alone is informational unless paired with another signal
        if self.config.get("classify", {}).get("contextual_off_hours", False):
            has_other = any(not h.downgraded and h.rule_id != "OFF_HOURS_ACTIVITY" for h in hits)
            for h in hits:
                if h.rule_id == "OFF_HOURS_ACTIVITY" and not has_other:
                    h.downgraded = True
                    h.weight = 0.15
                    h.downgrade_reason = "Routine off-hours activity on 24/7 live host without secondary indicator"

        return hits

    def _apply_benign_lookalike_policy(
        self,
        event: Dict[str, Any],
        hits: List[RuleHit],
        combined_text: str,
    ) -> None:
        """
        Check for benign look-alike scenarios (BLA-001 through BLA-004)
        and downgrade matching rule hits with an explicit explanation.
        """
        user = str(event.get("user") or "")
        process = str(event.get("process") or "")
        path = str(event.get("path") or "")
        host = str(event.get("host") or "")
        ts_str = event.get("ts")
        is_off = is_off_hours(ts_str)

        for hit in hits:
            # BLA-001: Password typo during business hours (not off hours)
            if hit.rule_id == "AUTH_FAIL_BURST" and not is_off:
                # If only modest count from standard workstation
                if "typo" in combined_text.lower() or "desktop" in host.lower():
                    hit.downgraded = True
                    hit.is_high_weight = False
                    hit.weight = 0.20
                    hit.downgrade_reason = "Authorized workstation typo during business hours (BLA-001)"

            # BLA-002: Nightly scheduled backup (backup-svc / tar / /backup)
            if hit.rule_id in ("LARGE_DATA_TRANSFER", "OFF_HOURS_ACTIVITY"):
                if "backup-svc" in user or "tar" in process or "/backup" in path or "backup" in combined_text.lower():
                    hit.downgraded = True
                    hit.is_high_weight = False
                    hit.weight = 0.10
                    hit.downgrade_reason = "Scheduled nightly maintenance backup by backup-svc (BLA-002)"

            # BLA-003: Authorized admin maintenance (admin_ops on sys-admin-01)
            if hit.rule_id == "PRIV_ESCALATION":
                if ("admin_ops" in user or "sys-admin-01" in host) and not is_off:
                    hit.downgraded = True
                    hit.is_high_weight = False
                    hit.weight = 0.25
                    hit.downgrade_reason = "Authorized admin maintenance during business window (BLA-003)"

            # BLA-004: Antivirus / security engine scan (defender-svc, clamav)
            if hit.rule_id == "SENSITIVE_PATH_ACCESS":
                if "defender" in user.lower() or "defender" in process.lower() or "clamav" in process.lower() or "antivirus" in combined_text.lower():
                    hit.downgraded = True
                    hit.is_high_weight = False
                    hit.weight = 0.10
                    hit.downgrade_reason = "Authorized antivirus security scan engine (BLA-004)"
