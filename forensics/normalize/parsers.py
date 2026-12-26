"""
forensics/normalize/parsers.py
==============================
Plug-in registry of log parsers for multi-source log normalization (PRD Phase 2).

Key requirements:
- Registry keyed by source_type: syslog_linux, app_jsonl, generic_csv, auth_log.
- Normalize into canonical schema:
    raw_line_no, raw_log, raw_sha256, ts_original, ts_utc, host, user,
    src_ip, dst_ip, dst_port, process, file_path, event_type, bytes,
    message, clean_message, extra_json.
- Unparseable lines become event_type='OTHER' with error notes in extra_json (never dropped!).
- LogDLR message cleaning: lowercase, strip non-alphabetic chars, collapse whitespace.
- SHA-256 computed per raw line.
"""

from __future__ import annotations

import csv
import hashlib
import json
import re
from datetime import datetime, timezone
from typing import Any, Callable, Dict, Optional, Tuple

# Regex patterns for entity extraction
IPV4_RE = re.compile(r"\b(?:(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\.){3}(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\b")
PORT_RE = re.compile(r"\b(?:port|DPT|SPT)\s*[=:]?\s*(\d{1,5})\b", re.IGNORECASE)
BYTES_RE = re.compile(r"\b(?:bytes|size|sent|received)\s*[=:]?\s*(\d+)\b", re.IGNORECASE)
FILE_PATH_RE = re.compile(r"(?:/[a-zA-Z0-9_\-\.\~]+(?:/[a-zA-Z0-9_\-\.\~]+)+|[A-Za-z]:\\[a-zA-Z0-9_\-\.\\]+)")
CLEAN_MSG_RE = re.compile(r"[^a-zA-Z]+")

SYSLOG_MONTHS = {
    "Jan": 1, "Feb": 2, "Mar": 3, "Apr": 4, "May": 5, "Jun": 6,
    "Jul": 7, "Aug": 8, "Sep": 9, "Oct": 10, "Nov": 11, "Dec": 12,
}


def clean_log_message(msg: str) -> str:
    """
    LogDLR message preprocessing (PRD §5.1, Phase 3 task 1):
    Lowercase, strip all non-alphabetic characters, collapse whitespace.
    """
    if not msg:
        return ""
    cleaned = CLEAN_MSG_RE.sub(" ", msg.lower()).strip()
    return cleaned


def sha256_line(text: str) -> str:
    """Compute hex SHA-256 of text encoded as UTF-8."""
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def parse_timestamp_iso(ts_str: str) -> Optional[datetime]:
    """Parse ISO 8601 UTC timestamp."""
    try:
        clean = ts_str.replace("Z", "+00:00")
        dt = datetime.fromisoformat(clean)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt.astimezone(timezone.utc)
    except Exception:
        return None


def parse_timestamp_syslog(ts_str: str, default_year: int = 2026) -> Optional[datetime]:
    """
    Parse RFC 3164 Syslog timestamp (e.g., 'Oct 15 08:30:15').
    Defaults year to 2026 if not present.
    """
    parts = ts_str.strip().split()
    if len(parts) < 3:
        return None
    month_str, day_str, time_str = parts[0], parts[1], parts[2]
    month = SYSLOG_MONTHS.get(month_str)
    if not month:
        return None
    try:
        day = int(day_str)
        t_parts = time_str.split(":")
        h, m, s = int(t_parts[0]), int(t_parts[1]), int(t_parts[2])
        return datetime(default_year, month, day, h, m, s, tzinfo=timezone.utc)
    except Exception:
        return None


def map_event_type(text: str, default: str = "OTHER") -> str:
    """Rule-based mapping from message strings to canonical event_type (PRD §5.1)."""
    t = text.lower()
    if "failed password" in t or "login failure" in t or "logon failure" in t or "authentication failed" in t:
        return "LOGIN_FAILURE"
    if "accepted publickey" in t or "accepted password" in t or "login success" in t or "logon succeeded" in t or "logged on" in t:
        return "LOGIN_SUCCESS"
    if "sudo" in t or "privilege" in t or "su -" in t or "root" in t and "command" in t:
        return "PRIVILEGE_CHANGE"
    if "file deleted" in t or "rm -f" in t or "unlink" in t:
        return "FILE_DELETE"
    if "file access" in t or "file read" in t or "opened document" in t or "tar -czf" in t or "openat" in t or "scanned file" in t:
        return "FILE_ACCESS"
    if "process created" in t or "execve" in t or "process_start" in t or "cmd" in t or "syscall=59" in t:
        return "PROCESS_START"
    if "data transfer" in t or "rsync" in t or "exfil" in t or "outbound data" in t or "scp" in t:
        return "DATA_TRANSFER"
    if "network connection" in t or "connection" in t or "wfp" in t or "get /" in t or "post /" in t:
        return "NETWORK_CONNECTION"
    if "logout" in t or "session closed" in t:
        return "LOGOUT"
    return default


# -----------------------------------------------------------------------------
# Parser Implementations
# -----------------------------------------------------------------------------

def parse_syslog_linux(line: str, line_no: int) -> Dict[str, Any]:
    """Parse standard Linux syslog or auth.log line (RFC 3164)."""
    raw_sha = sha256_line(line)
    # Example format: "Oct 15 08:30:15 linux-core-01 sshd[4912]: Accepted publickey for alice from 10.0.1.15 port 49822 ssh2"
    # Matches: Month Day Time Host Proc[PID]: Msg
    syslog_re = re.compile(
        r"^([A-Z][a-z]{2}\s+\d+\s+\d{2}:\d{2}:\d{2})\s+([a-zA-Z0-9_\-\.]+)\s+([^:\s]+?)(?:\[(\d+)\])?:\s*(.*)$"
    )
    m = syslog_re.match(line)
    if not m:
        # Fallback unparseable line
        ts_utc = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        return {
            "raw_line_no": line_no,
            "raw_log": line,
            "raw_sha256": raw_sha,
            "ts_original": line[:15],
            "ts_utc": ts_utc,
            "host": None,
            "user": None,
            "src_ip": None,
            "dst_ip": None,
            "dst_port": None,
            "process": None,
            "file_path": None,
            "event_type": "OTHER",
            "bytes": None,
            "message": line,
            "clean_message": clean_log_message(line),
            "extra_json": json.dumps({"parse_warning": "syslog_regex_mismatch"}),
        }

    ts_orig, host, proc, pid_str, msg = m.groups()
    dt = parse_timestamp_syslog(ts_orig)
    ts_utc = dt.strftime("%Y-%m-%dT%H:%M:%SZ") if dt else datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")

    # Extract entities
    ips = IPV4_RE.findall(msg)
    src_ip = ips[0] if len(ips) > 0 else None
    dst_ip = ips[1] if len(ips) > 1 else None

    ports = PORT_RE.findall(msg)
    dst_port = int(ports[0]) if ports else None

    bytes_matches = BYTES_RE.findall(msg)
    bytes_val = int(bytes_matches[0]) if bytes_matches else None

    file_matches = FILE_PATH_RE.findall(msg)
    file_path = file_matches[0] if file_matches else None

    # User extraction heuristics
    user = None
    user_match = re.search(r"\b(?:for|user)\s+([a-zA-Z0-9_\-\.]+)\b", msg, re.IGNORECASE)
    if user_match and user_match.group(1).lower() not in {"invalid", "authenticating", "accepted", "failed"}:
        user = user_match.group(1)
    elif "USER=" in msg:
        u_match = re.search(r"USER=([a-zA-Z0-9_\-\.]+)", msg)
        if u_match:
            user = u_match.group(1)

    event_type = map_event_type(f"{proc}: {msg}")

    return {
        "raw_line_no": line_no,
        "raw_log": line,
        "raw_sha256": raw_sha,
        "ts_original": ts_orig,
        "ts_utc": ts_utc,
        "host": host,
        "user": user,
        "src_ip": src_ip,
        "dst_ip": dst_ip,
        "dst_port": dst_port,
        "process": proc,
        "file_path": file_path,
        "event_type": event_type,
        "bytes": bytes_val,
        "message": msg,
        "clean_message": clean_log_message(msg),
        "extra_json": json.dumps({"pid": int(pid_str)}) if pid_str else None,
    }


def parse_app_jsonl(line: str, line_no: int) -> Dict[str, Any]:
    """Parse Windows Security / Application JSON lines event."""
    raw_sha = sha256_line(line)
    try:
        data = json.loads(line)
    except Exception as e:
        ts_utc = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        return {
            "raw_line_no": line_no,
            "raw_log": line,
            "raw_sha256": raw_sha,
            "ts_original": "",
            "ts_utc": ts_utc,
            "host": None,
            "user": None,
            "src_ip": None,
            "dst_ip": None,
            "dst_port": None,
            "process": None,
            "file_path": None,
            "event_type": "OTHER",
            "bytes": None,
            "message": line,
            "clean_message": clean_log_message(line),
            "extra_json": json.dumps({"parse_warning": f"json_decode_error: {str(e)}"}),
        }

    ts_orig = (
        data.get("timestamp")
        or data.get("ts_utc")
        or data.get("ts")
        or data.get("@timestamp")
        or data.get("time")
        or data.get("date")
        or ""
    )
    dt = parse_timestamp_iso(str(ts_orig)) if ts_orig else None
    ts_utc = dt.strftime("%Y-%m-%dT%H:%M:%SZ") if dt else datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")

    msg = str(
        data.get("message")
        or data.get("msg")
        or data.get("detail")
        or data.get("description")
        or ""
    )
    if not msg:
        # Build readable summary from structured JSON fields when 'message' is absent
        msg = " ".join(f"{k}={v}" for k, v in data.items() if k not in {"timestamp", "ts_utc", "@timestamp"} and v is not None)

    event_type = data.get("event_type") or data.get("action") or data.get("event") or map_event_type(msg)
    host = data.get("host") or data.get("server") or data.get("service") or data.get("computer")
    user = data.get("user") or data.get("username") or data.get("actor") or data.get("account")
    src_ip = data.get("src_ip") or data.get("client_ip") or data.get("ip") or data.get("remote_addr")
    dst_ip = data.get("dst_ip") or data.get("dest_ip")
    process = data.get("process") or data.get("service") or data.get("app")
    file_path = data.get("file_path") or data.get("path") or data.get("uri")
    bytes_val = data.get("bytes") or data.get("bytes_sent") or data.get("amount")

    known_keys = {
        "timestamp", "ts_utc", "ts", "@timestamp", "time", "date",
        "host", "server", "service", "computer",
        "user", "username", "actor", "account",
        "src_ip", "client_ip", "ip", "remote_addr",
        "dst_ip", "dest_ip", "dst_port", "process", "app",
        "file_path", "path", "uri", "event_type", "action", "event",
        "bytes", "bytes_sent", "amount", "message", "msg", "detail", "description",
    }

    return {
        "raw_line_no": line_no,
        "raw_log": line,
        "raw_sha256": raw_sha,
        "ts_original": str(ts_orig),
        "ts_utc": ts_utc,
        "host": host,
        "user": user,
        "src_ip": src_ip,
        "dst_ip": dst_ip,
        "dst_port": data.get("dst_port"),
        "process": process,
        "file_path": file_path,
        "event_type": str(event_type),
        "bytes": bytes_val,
        "message": msg,
        "clean_message": clean_log_message(msg),
        "extra_json": json.dumps({k: v for k, v in data.items() if k not in known_keys}),
    }


def parse_generic_csv(line: str, line_no: int) -> Dict[str, Any]:
    """Parse generic CSV line formatted as timestamp,host,user,src_ip,event_type,message,label."""
    raw_sha = sha256_line(line)
    try:
        reader = csv.reader([line])
        row = next(reader)
    except Exception as e:
        ts_utc = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        return {
            "raw_line_no": line_no,
            "raw_log": line,
            "raw_sha256": raw_sha,
            "ts_original": "",
            "ts_utc": ts_utc,
            "host": None,
            "user": None,
            "src_ip": None,
            "dst_ip": None,
            "dst_port": None,
            "process": None,
            "file_path": None,
            "event_type": "OTHER",
            "bytes": None,
            "message": line,
            "clean_message": clean_log_message(line),
            "extra_json": json.dumps({"parse_warning": f"csv_decode_error: {str(e)}"}),
        }

    # If row is header
    if row and row[0].lower() == "timestamp":
        return {
            "raw_line_no": line_no,
            "raw_log": line,
            "raw_sha256": raw_sha,
            "ts_original": "HEADER",
            "ts_utc": "1970-01-01T00:00:00Z",
            "host": None,
            "user": None,
            "src_ip": None,
            "dst_ip": None,
            "dst_port": None,
            "process": None,
            "file_path": None,
            "event_type": "OTHER",
            "bytes": None,
            "message": line,
            "clean_message": clean_log_message(line),
            "extra_json": json.dumps({"is_header": True}),
        }

    ts_orig = row[0] if len(row) > 0 else ""
    dt = parse_timestamp_iso(ts_orig)
    ts_utc = dt.strftime("%Y-%m-%dT%H:%M:%SZ") if dt else datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")

    host = row[1] if len(row) > 1 else None
    user = row[2] if len(row) > 2 else None
    src_ip = row[3] if len(row) > 3 else None
    event_type = row[4] if len(row) > 4 else "OTHER"
    msg = row[5] if len(row) > 5 else ""

    return {
        "raw_line_no": line_no,
        "raw_log": line,
        "raw_sha256": raw_sha,
        "ts_original": ts_orig,
        "ts_utc": ts_utc,
        "host": host,
        "user": user,
        "src_ip": src_ip,
        "dst_ip": None,
        "dst_port": None,
        "process": None,
        "file_path": None,
        "event_type": event_type,
        "bytes": None,
        "message": msg,
        "clean_message": clean_log_message(msg),
        "extra_json": None,
    }


NGINX_COMBINED_RE = re.compile(
    r'^(\S+)\s+\S+\s+(\S+)\s+\[([^\]]+)\]\s+"([A-Z]+)\s+([^\s"]+)\s+[^"]*"\s+(\d{3})\s+(\d+|-)(?:\s+"([^"]*)"\s+"([^"]*)")?'
)


def parse_nginx_access(line: str, line_no: int) -> Dict[str, Any]:
    """Parse Nginx / Apache combined access log lines."""
    raw_sha = sha256_line(line)
    m = NGINX_COMBINED_RE.match(line.strip())
    if not m:
        ts_utc = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        return {
            "raw_line_no": line_no,
            "raw_log": line,
            "raw_sha256": raw_sha,
            "ts_original": "",
            "ts_utc": ts_utc,
            "host": None,
            "user": None,
            "src_ip": None,
            "dst_ip": None,
            "dst_port": None,
            "process": "nginx",
            "file_path": None,
            "event_type": "OTHER",
            "bytes": None,
            "message": line,
            "clean_message": clean_log_message(line),
            "extra_json": json.dumps({"parse_warning": "nginx_regex_mismatch"}),
        }

    src_ip, ident_user, ts_orig, method, path, status_str, bytes_str, referer, ua = m.groups()
    user = None if ident_user == "-" else ident_user
    status = int(status_str)
    bytes_val = int(bytes_str) if bytes_str.isdigit() else 0

    try:
        dt = datetime.strptime(ts_orig, "%d/%b/%Y:%H:%M:%S %z").astimezone(timezone.utc)
        ts_utc = dt.strftime("%Y-%m-%dT%H:%M:%SZ")
    except Exception:
        ts_utc = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")

    if status >= 500:
        event_type = "SERVICE_ERROR"
    elif status in (401, 403):
        event_type = "LOGIN_FAILURE"
    else:
        event_type = "NETWORK_CONNECTION"

    msg = f'{method} {path} status={status} bytes={bytes_val} ua="{ua or "-"}"'
    return {
        "raw_line_no": line_no,
        "raw_log": line,
        "raw_sha256": raw_sha,
        "ts_original": ts_orig,
        "ts_utc": ts_utc,
        "host": "web-gateway",
        "user": user,
        "src_ip": src_ip,
        "dst_ip": None,
        "dst_port": 443,
        "process": "nginx",
        "file_path": path,
        "event_type": event_type,
        "bytes": bytes_val,
        "message": msg,
        "clean_message": clean_log_message(f"{method} {path} status {status} {ua or ''}"),
        "extra_json": json.dumps({"method": method, "status": status, "referer": referer, "user_agent": ua}),
    }


GENERIC_TS_LOG_RE = re.compile(
    r"^(\d{4}-\d{2}-\d{2}[T\s]\d{2}:\d{2}:\d{2})(?:[.,]\d+)?\s*[,|\s]\s*(Info|Information|Warn|Warning|Error|Critical|Fatal|Debug)?\s*[:-]?\s*(.*)$",
    re.IGNORECASE,
)


def parse_generic_log(line: str, line_no: int) -> Dict[str, Any]:
    """Parse generic YYYY-MM-DD HH:MM:SS timestamped logs (Windows DISM/CBS, Python/Java logs)."""
    raw_sha = sha256_line(line)
    m = GENERIC_TS_LOG_RE.match(line.strip())
    if not m:
        ts_utc = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        return {
            "raw_line_no": line_no,
            "raw_log": line,
            "raw_sha256": raw_sha,
            "ts_original": "",
            "ts_utc": ts_utc,
            "host": None,
            "user": None,
            "src_ip": None,
            "dst_ip": None,
            "dst_port": None,
            "process": None,
            "file_path": None,
            "event_type": "OTHER",
            "bytes": None,
            "message": line,
            "clean_message": clean_log_message(line),
            "extra_json": None,
        }

    ts_part, level_part, msg = m.groups()
    dt = parse_timestamp_iso(ts_part.replace(" ", "T"))
    ts_utc = dt.strftime("%Y-%m-%dT%H:%M:%SZ") if dt else datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    lvl = (level_part or "INFO").upper()
    if lvl in ("ERROR", "CRITICAL", "FATAL"):
        event_type = "WIN_ERROR"
    elif lvl in ("WARN", "WARNING"):
        event_type = "WIN_WARNING"
    else:
        event_type = map_event_type(msg)

    ips = IPV4_RE.findall(msg)
    return {
        "raw_line_no": line_no,
        "raw_log": line,
        "raw_sha256": raw_sha,
        "ts_original": ts_part,
        "ts_utc": ts_utc,
        "host": "local-host",
        "user": None,
        "src_ip": ips[0] if ips else None,
        "dst_ip": ips[1] if len(ips) > 1 else None,
        "dst_port": None,
        "process": msg.split()[0][:32] if msg else None,
        "file_path": None,
        "event_type": event_type,
        "bytes": None,
        "message": msg.strip(),
        "clean_message": clean_log_message(msg),
        "extra_json": json.dumps({"level": lvl}),
    }


def detect_source_type(sample_lines: list[str]) -> str:
    """Heuristically detect log format from non-empty sample lines."""
    for raw in sample_lines:
        s = raw.strip()
        if not s:
            continue
        if s.startswith("{") and s.endswith("}"):
            return "app_jsonl"
        if NGINX_COMBINED_RE.match(s):
            return "nginx_access"
        if GENERIC_TS_LOG_RE.match(s):
            return "generic_log"
        if "," in s and not re.match(r"^[A-Z][a-z]{2}\s+\d+\s+\d{2}:\d{2}:\d{2}", s):
            return "generic_csv"
        return "syslog_linux"
    return "syslog_linux"


# -----------------------------------------------------------------------------
# Parser Registry
# -----------------------------------------------------------------------------

PARSER_REGISTRY: Dict[str, Callable[[str, int], Dict[str, Any]]] = {
    "syslog_linux": parse_syslog_linux,
    "auth_log": parse_syslog_linux,
    "app_jsonl": parse_app_jsonl,
    "generic_csv": parse_generic_csv,
    "nginx_access": parse_nginx_access,
    "generic_log": parse_generic_log,
}


def get_parser(source_type: str) -> Callable[[str, int], Dict[str, Any]]:
    """Retrieve the parsing function for a given source_type."""
    if source_type in PARSER_REGISTRY:
        return PARSER_REGISTRY[source_type]
    raise ValueError(
        f"Unknown source_type '{source_type}'. "
        f"Supported types: {list(PARSER_REGISTRY.keys())}"
    )
