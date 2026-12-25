"""
forensics/synth/generator.py
============================
Deterministic synthetic multi-source log generator with ground truth.
Implements PRD Phase 1:
- System A: Linux syslog format (source domain - high volume)
- System B: Windows JSON lines format (target domain - low volume)
- Injects >=8 attack campaigns spanning both systems with stage labels
- Injects benign look-alike events (failed logins, scheduled admin tasks, backups)
- Output files:
    * data/synthetic/system_a/system_a.log
    * data/synthetic/system_b/system_b.jsonl
    * data/synthetic/ground_truth.json
    * data/synthetic/sample_logs.csv
- Deterministic with fixed seed: same seed gives identical outputs.
- Attack events strictly < 5% of total events.
- All files strictly ordered chronologically.
"""

from __future__ import annotations

import csv
import hashlib
import json
import logging
import random
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from forensics.synth.scenarios import (
    AttackCampaign,
    AttackStage,
    BenignLookalike,
    build_attack_campaigns,
    build_benign_lookalikes,
)

logger = logging.getLogger(__name__)


# Standard RFC 3164 Syslog timestamp format: "Oct 15 08:24:10"
SYSLOG_MONTHS = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"]


def _format_syslog_timestamp(dt: datetime) -> str:
    """Format datetime as standard syslog timestamp, e.g., 'Oct 15 08:30:15'."""
    month_name = SYSLOG_MONTHS[dt.month - 1]
    # In syslog, day is space-padded if single digit
    day_str = f"{dt.day:2d}"
    return f"{month_name} {day_str} {dt.strftime('%H:%M:%S')}"


def _format_iso_timestamp(dt: datetime) -> str:
    """Format datetime as ISO 8601 UTC string."""
    return dt.strftime("%Y-%m-%dT%H:%M:%SZ")


def _sha256(text: str) -> str:
    """Compute hex SHA-256 of text encoded as UTF-8."""
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


# -----------------------------------------------------------------------------
# Synthetic Log Event Representation
# -----------------------------------------------------------------------------

class SyntheticEvent:
    """Internal representation of a generated event before file serialization."""

    def __init__(
        self,
        dt: datetime,
        system: str,                 # 'system_a' or 'system_b'
        raw_log: str,
        event_type: str,
        host: str,
        user: Optional[str] = None,
        src_ip: Optional[str] = None,
        dst_ip: Optional[str] = None,
        dst_port: Optional[int] = None,
        process: Optional[str] = None,
        file_path: Optional[str] = None,
        bytes_transferred: Optional[int] = None,
        message: str = "",
        is_attack: bool = False,
        incident_id: Optional[str] = None,
        stage: Optional[str] = None,
        is_benign_lookalike: bool = False,
        lookalike_id: Optional[str] = None,
    ) -> None:
        self.dt = dt
        self.system = system
        self.raw_log = raw_log
        self.raw_sha256 = _sha256(raw_log)
        self.event_type = event_type
        self.host = host
        self.user = user
        self.src_ip = src_ip
        self.dst_ip = dst_ip
        self.dst_port = dst_port
        self.process = process
        self.file_path = file_path
        self.bytes_transferred = bytes_transferred
        self.message = message
        self.is_attack = is_attack
        self.incident_id = incident_id
        self.stage = stage
        self.is_benign_lookalike = is_benign_lookalike
        self.lookalike_id = lookalike_id


# -----------------------------------------------------------------------------
# Routine Benign Event Generators
# -----------------------------------------------------------------------------

LINUX_USERS = ["alice", "bob", "carol", "david", "service_worker", "sysadmin", "www-data"]
WINDOWS_USERS = ["alice", "bob", "charlie", "david", "svc_app", "admin_local", "SYSTEM"]
INTERNAL_IPS_A = ["10.0.1.15", "10.0.1.22", "10.0.1.55", "10.0.1.80", "10.0.1.102"]
INTERNAL_IPS_B = ["10.0.2.14", "10.0.2.45", "10.0.2.78", "10.0.2.104", "10.0.2.150"]
LINUX_HOSTS = ["linux-core-01", "linux-db-01", "linux-app-02"]
WINDOWS_HOSTS = ["WIN-SRV-02", "WIN-DESK-104", "WIN-APP-01"]


def _make_routine_linux_event(dt: datetime, rng: random.Random) -> SyntheticEvent:
    """Generate a single routine benign Linux syslog event."""
    host = rng.choice(LINUX_HOSTS)
    user = rng.choice(LINUX_USERS)
    src_ip = rng.choice(INTERNAL_IPS_A)
    pid = rng.randint(1000, 65000)
    port = rng.randint(1024, 65535)
    ts_syslog = _format_syslog_timestamp(dt)

    event_kind = rng.choices(
        ["ssh_login", "sudo_cmd", "cron_job", "file_access", "web_access", "network_conn"],
        weights=[30, 10, 20, 20, 15, 5],
        k=1,
    )[0]

    if event_kind == "ssh_login":
        event_type = "LOGIN_SUCCESS"
        process = "sshd"
        message = f"Accepted publickey for {user} from {src_ip} port {port} ssh2"
        raw_log = f"{ts_syslog} {host} {process}[{pid}]: {message}"
        return SyntheticEvent(
            dt=dt, system="system_a", raw_log=raw_log, event_type=event_type,
            host=host, user=user, src_ip=src_ip, dst_port=22, process=process, message=message,
        )
    elif event_kind == "sudo_cmd":
        event_type = "PRIVILEGE_CHANGE"
        process = "sudo"
        cmd = rng.choice(["/bin/systemctl status nginx", "/bin/cat /var/log/syslog", "/usr/bin/top -b -n 1"])
        message = f"{user} : TTY=pts/0 ; PWD=/home/{user} ; USER=root ; COMMAND={cmd}"
        raw_log = f"{ts_syslog} {host} {process}: {message}"
        return SyntheticEvent(
            dt=dt, system="system_a", raw_log=raw_log, event_type=event_type,
            host=host, user=user, process=process, message=message,
        )
    elif event_kind == "cron_job":
        event_type = "PROCESS_START"
        process = "CRON"
        message = f"({user}) CMD (/usr/local/bin/check_disk_usage.sh > /dev/null 2>&1)"
        raw_log = f"{ts_syslog} {host} {process}[{pid}]: {message}"
        return SyntheticEvent(
            dt=dt, system="system_a", raw_log=raw_log, event_type=event_type,
            host=host, user=user, process=process, message=message,
        )
    elif event_kind == "file_access":
        event_type = "FILE_ACCESS"
        process = "auditd"
        path = rng.choice(["/etc/hosts", "/var/log/syslog", "/home/alice/notes.txt", "/opt/app/config.ini"])
        message = f"type=SYSCALL arch=c000003e syscall=257 success=yes exit=3 pid={pid} comm=\"cat\" exe=\"/usr/bin/cat\" path=\"{path}\""
        raw_log = f"{ts_syslog} {host} {process}[{pid}]: {message}"
        return SyntheticEvent(
            dt=dt, system="system_a", raw_log=raw_log, event_type=event_type,
            host=host, user=user, file_path=path, process="cat", message=message,
        )
    elif event_kind == "web_access":
        event_type = "NETWORK_CONNECTION"
        process = "nginx"
        bytes_t = rng.randint(200, 15000)
        message = f"{src_ip} - {user} [{dt.strftime('%d/%b/%Y:%H:%M:%S +0000')}] \"GET /dashboard/index.html HTTP/1.1\" 200 {bytes_t}"
        raw_log = f"{ts_syslog} {host} {process}: {message}"
        return SyntheticEvent(
            dt=dt, system="system_a", raw_log=raw_log, event_type=event_type,
            host=host, user=user, src_ip=src_ip, bytes_transferred=bytes_t, process=process, message=message,
        )
    else:  # network_conn
        event_type = "NETWORK_CONNECTION"
        process = "kernel"
        dst_ip = rng.choice(["10.0.1.1", "10.0.1.254", "8.8.8.8"])
        message = f"[UFW ALLOW] IN=eth0 OUT= SRC={src_ip} DST={dst_ip} PROTO=TCP SPT={port} DPT=443"
        raw_log = f"{ts_syslog} {host} {process}: {message}"
        return SyntheticEvent(
            dt=dt, system="system_a", raw_log=raw_log, event_type=event_type,
            host=host, src_ip=src_ip, dst_ip=dst_ip, dst_port=443, process=process, message=message,
        )


def _make_routine_windows_event(dt: datetime, rng: random.Random) -> SyntheticEvent:
    """Generate a single routine benign Windows JSONL event."""
    host = rng.choice(WINDOWS_HOSTS)
    user = rng.choice(WINDOWS_USERS)
    src_ip = rng.choice(INTERNAL_IPS_B)
    ts_iso = _format_iso_timestamp(dt)

    event_kind = rng.choices(
        ["logon", "process_creation", "file_read", "network_wfp"],
        weights=[35, 30, 25, 10],
        k=1,
    )[0]

    if event_kind == "logon":
        event_id = 4624
        event_type = "LOGIN_SUCCESS"
        proc = "C:\\Windows\\System32\\lsass.exe"
        msg = f"An account was successfully logged on. Account Name: {user}, Logon Type: 3, Workstation: {host}"
        data = {
            "timestamp": ts_iso,
            "host": host,
            "source": "Microsoft-Windows-Security-Auditing",
            "event_id": event_id,
            "event_type": event_type,
            "user": user,
            "domain": "CORP",
            "src_ip": src_ip,
            "process": proc,
            "status": "SUCCESS",
            "message": msg,
        }
        raw_log = json.dumps(data)
        return SyntheticEvent(
            dt=dt, system="system_b", raw_log=raw_log, event_type=event_type,
            host=host, user=user, src_ip=src_ip, process=proc, message=msg,
        )
    elif event_kind == "process_creation":
        event_id = 4688
        event_type = "PROCESS_START"
        proc = rng.choice(["C:\\Windows\\System32\\svchost.exe", "C:\\Windows\\explorer.exe", "C:\\Program Files\\Edge\\msedge.exe"])
        msg = f"A new process has been created. Creator Process: services.exe, Target: {proc}"
        data = {
            "timestamp": ts_iso,
            "host": host,
            "source": "Microsoft-Windows-Security-Auditing",
            "event_id": event_id,
            "event_type": event_type,
            "user": user,
            "domain": "CORP",
            "process": proc,
            "status": "SUCCESS",
            "message": msg,
        }
        raw_log = json.dumps(data)
        return SyntheticEvent(
            dt=dt, system="system_b", raw_log=raw_log, event_type=event_type,
            host=host, user=user, process=proc, message=msg,
        )
    elif event_kind == "file_read":
        event_id = 4663
        event_type = "FILE_ACCESS"
        path = rng.choice([
            "C:\\Shares\\Marketing\\Q4_Strategy.pptx",
            "C:\\Users\\alice\\Documents\\meeting_notes.txt",
            "C:\\ProgramData\\Application\\settings.json",
        ])
        msg = f"An attempt was made to access an object. Object Name: {path}, Access: ReadData"
        data = {
            "timestamp": ts_iso,
            "host": host,
            "source": "Microsoft-Windows-Security-Auditing",
            "event_id": event_id,
            "event_type": event_type,
            "user": user,
            "domain": "CORP",
            "file_path": path,
            "process": "explorer.exe",
            "message": msg,
        }
        raw_log = json.dumps(data)
        return SyntheticEvent(
            dt=dt, system="system_b", raw_log=raw_log, event_type=event_type,
            host=host, user=user, file_path=path, process="explorer.exe", message=msg,
        )
    else:  # network_wfp
        event_id = 5156
        event_type = "NETWORK_CONNECTION"
        dst_ip = rng.choice(["10.0.1.10", "10.0.2.1", "10.0.2.254"])
        dst_port = rng.choice([443, 80, 53, 445])
        msg = f"The Windows Filtering Platform has permitted a connection. Target: {dst_ip}:{dst_port}"
        data = {
            "timestamp": ts_iso,
            "host": host,
            "source": "Microsoft-Windows-Security-Auditing",
            "event_id": event_id,
            "event_type": event_type,
            "user": user,
            "domain": "CORP",
            "src_ip": src_ip,
            "dst_ip": dst_ip,
            "dst_port": dst_port,
            "process": "System",
            "message": msg,
        }
        raw_log = json.dumps(data)
        return SyntheticEvent(
            dt=dt, system="system_b", raw_log=raw_log, event_type=event_type,
            host=host, user=user, src_ip=src_ip, dst_ip=dst_ip, dst_port=dst_port, process="System", message=msg,
        )


# -----------------------------------------------------------------------------
# Main Generator Orchestrator
# -----------------------------------------------------------------------------

def generate_synthetic_dataset(
    output_dir: Path | str,
    seed: int = 42,
    normal_a: int = 60000,
    normal_b: int = 6000,
) -> Dict[str, Any]:
    """
    Generate synthetic datasets for System A and System B along with ground truth.

    Args:
        output_dir: Base directory for outputs (e.g. data/synthetic).
        seed: RNG seed for 100% deterministic generation.
        normal_a: Target count of normal events for System A (Linux syslog).
        normal_b: Target count of normal events for System B (Windows JSONL).

    Returns:
        Summary dict containing counts and file paths.
    """
    out_path = Path(output_dir)
    out_path.mkdir(parents=True, exist_ok=True)
    dir_a = out_path / "system_a"
    dir_b = out_path / "system_b"
    dir_a.mkdir(parents=True, exist_ok=True)
    dir_b.mkdir(parents=True, exist_ok=True)

    rng = random.Random(seed)

    # Base start time: 7-day span
    start_time = datetime(2026, 10, 15, 8, 0, 0, tzinfo=timezone.utc)
    total_time_span_s = 7 * 24 * 3600  # 7 days

    logger.info("Initializing synthetic generation with seed=%d (normal_a=%d, normal_b=%d)", seed, normal_a, normal_b)

    # 1. Collect attack campaigns and benign look-alikes
    campaigns = build_attack_campaigns()
    lookalikes = build_benign_lookalikes()

    events_a: List[SyntheticEvent] = []
    events_b: List[SyntheticEvent] = []

    # 2. Schedule attack campaigns evenly across the timeline
    # Distribute 8 campaigns across the 7 days
    campaign_interval_s = total_time_span_s // (len(campaigns) + 1)
    attack_events_all: List[SyntheticEvent] = []

    for idx, camp in enumerate(campaigns):
        camp_start_s = campaign_interval_s * (idx + 1) + rng.randint(-1800, 1800)
        curr_dt = start_time + timedelta(seconds=camp_start_s)

        for stg in camp.stages:
            for r in range(stg.repeat_count):
                curr_dt += timedelta(seconds=stg.duration_s + rng.randint(0, 3))
                port = stg.dst_port or rng.randint(1024, 65535)
                pid = rng.randint(2000, 60000)

                if stg.system == "system_a":
                    ts_str = _format_syslog_timestamp(curr_dt)
                    msg = stg.message_linux.format(port=port, pid=pid)
                    proc_str = f" {stg.process}[{pid}]:" if stg.process else ":"
                    raw_log = f"{ts_str} {stg.host}{proc_str} {msg}"
                    ev = SyntheticEvent(
                        dt=curr_dt, system="system_a", raw_log=raw_log, event_type=stg.event_type,
                        host=stg.host, user=stg.user, src_ip=stg.src_ip, dst_ip=stg.dst_ip,
                        dst_port=stg.dst_port, process=stg.process, file_path=stg.file_path,
                        bytes_transferred=stg.bytes_transferred, message=msg,
                        is_attack=True, incident_id=camp.incident_id, stage=stg.stage,
                    )
                    events_a.append(ev)
                    attack_events_all.append(ev)
                else:  # system_b
                    ts_iso = _format_iso_timestamp(curr_dt)
                    msg = stg.message_windows.format(port=port, pid=pid)
                    data = {
                        "timestamp": ts_iso,
                        "host": stg.host,
                        "source": "Microsoft-Windows-Security-Auditing",
                        "event_id": 4624 if "login" in stg.stage else (4688 if "process" in stg.stage else 4663),
                        "event_type": stg.event_type,
                        "user": stg.user,
                        "domain": "CORP",
                        "src_ip": stg.src_ip,
                        "dst_ip": stg.dst_ip,
                        "dst_port": stg.dst_port,
                        "process": stg.process,
                        "file_path": stg.file_path,
                        "bytes": stg.bytes_transferred,
                        "status": "FAILURE" if "FAILURE" in stg.event_type else "SUCCESS",
                        "message": msg,
                    }
                    raw_log = json.dumps(data)
                    ev = SyntheticEvent(
                        dt=curr_dt, system="system_b", raw_log=raw_log, event_type=stg.event_type,
                        host=stg.host, user=stg.user, src_ip=stg.src_ip, dst_ip=stg.dst_ip,
                        dst_port=stg.dst_port, process=stg.process, file_path=stg.file_path,
                        bytes_transferred=stg.bytes_transferred, message=msg,
                        is_attack=True, incident_id=camp.incident_id, stage=stg.stage,
                    )
                    events_b.append(ev)
                    attack_events_all.append(ev)

    # 3. Schedule benign look-alikes across the timeline
    lookalike_events_all: List[SyntheticEvent] = []
    for bla in lookalikes:
        # Inject each lookalike scenario 10-15 times throughout the week
        occurrences = rng.randint(8, 14)
        for _ in range(occurrences):
            bla_time_s = rng.randint(0, total_time_span_s)
            curr_dt = start_time + timedelta(seconds=bla_time_s)
            port = bla.dst_port or rng.randint(1024, 65535)
            pid = rng.randint(2000, 60000)

            for _ in range(bla.repeat_count):
                curr_dt += timedelta(seconds=rng.randint(2, 8))
                if bla.system == "system_a":
                    ts_str = _format_syslog_timestamp(curr_dt)
                    msg = bla.message_linux.format(port=port, pid=pid)
                    proc_str = f" {bla.process}[{pid}]:" if bla.process else ":"
                    raw_log = f"{ts_str} {bla.host}{proc_str} {msg}"
                    ev = SyntheticEvent(
                        dt=curr_dt, system="system_a", raw_log=raw_log, event_type=bla.event_type,
                        host=bla.host, user=bla.user, src_ip=bla.src_ip, dst_ip=bla.dst_ip,
                        dst_port=bla.dst_port, process=bla.process, file_path=bla.file_path,
                        bytes_transferred=bla.bytes_transferred, message=msg,
                        is_attack=False, is_benign_lookalike=True, lookalike_id=bla.scenario_id,
                    )
                    events_a.append(ev)
                    lookalike_events_all.append(ev)
                else:
                    ts_iso = _format_iso_timestamp(curr_dt)
                    msg = bla.message_windows.format(port=port, pid=pid)
                    data = {
                        "timestamp": ts_iso,
                        "host": bla.host,
                        "source": "Microsoft-Windows-Security-Auditing",
                        "event_id": 4624 if "LOGIN" in bla.event_type else 4663,
                        "event_type": bla.event_type,
                        "user": bla.user,
                        "domain": "CORP",
                        "src_ip": bla.src_ip,
                        "file_path": bla.file_path,
                        "process": bla.process,
                        "bytes": bla.bytes_transferred,
                        "status": "SUCCESS",
                        "message": msg,
                    }
                    raw_log = json.dumps(data)
                    ev = SyntheticEvent(
                        dt=curr_dt, system="system_b", raw_log=raw_log, event_type=bla.event_type,
                        host=bla.host, user=bla.user, src_ip=bla.src_ip, file_path=bla.file_path,
                        bytes_transferred=bla.bytes_transferred, message=msg,
                        is_attack=False, is_benign_lookalike=True, lookalike_id=bla.scenario_id,
                    )
                    events_b.append(ev)
                    lookalike_events_all.append(ev)

    # 4. Generate routine normal events
    needed_a = max(0, normal_a - len(events_a))
    needed_b = max(0, normal_b - len(events_b))

    logger.info("Generating %d routine events for System A and %d for System B", needed_a, needed_b)

    for _ in range(needed_a):
        offset_s = rng.randint(0, total_time_span_s)
        dt = start_time + timedelta(seconds=offset_s)
        events_a.append(_make_routine_linux_event(dt, rng))

    for _ in range(needed_b):
        offset_s = rng.randint(0, total_time_span_s)
        dt = start_time + timedelta(seconds=offset_s)
        events_b.append(_make_routine_windows_event(dt, rng))

    # 5. Sort chronologically per system
    events_a.sort(key=lambda e: e.dt)
    events_b.sort(key=lambda e: e.dt)

    total_events = len(events_a) + len(events_b)
    attack_count = len(attack_events_all)
    attack_pct = (attack_count / total_events) * 100.0 if total_events > 0 else 0.0

    logger.info(
        "Generated total %d events (%d A, %d B). Attack events: %d (%.2f%%). Benign look-alikes: %d",
        total_events, len(events_a), len(events_b), attack_count, attack_pct, len(lookalike_events_all),
    )

    # 6. Write output files
    file_a = dir_a / "system_a.log"
    file_b = dir_b / "system_b.jsonl"

    with file_a.open("w", encoding="utf-8") as fa:
        for ev in events_a:
            fa.write(ev.raw_log + "\n")

    with file_b.open("w", encoding="utf-8") as fb:
        for ev in events_b:
            fb.write(ev.raw_log + "\n")

    # 7. Build ground_truth.json (PRD §4.4: isolated, never read by detectors or correlators)
    ground_truth: Dict[str, Any] = {
        "generated_at": _format_iso_timestamp(datetime.now(timezone.utc)),
        "seed": seed,
        "stats": {
            "total_events": total_events,
            "system_a_events": len(events_a),
            "system_b_events": len(events_b),
            "attack_events": attack_count,
            "attack_percentage": round(attack_pct, 3),
            "benign_lookalike_events": len(lookalike_events_all),
            "incident_count": len(campaigns),
        },
        "incidents": {
            c.incident_id: {
                "incident_id": c.incident_id,
                "title": c.title,
                "description": c.description,
                "campaign_type": c.campaign_type,
                "expected_assets": c.expected_assets,
                "expected_stage_order": c.expected_stage_order,
            }
            for c in campaigns
        },
        "events_system_a": [
            {
                "line_no": idx + 1,
                "ts_utc": _format_iso_timestamp(ev.dt),
                "raw_sha256": ev.raw_sha256,
                "is_attack": ev.is_attack,
                "incident_id": ev.incident_id,
                "stage": ev.stage,
                "is_benign_lookalike": ev.is_benign_lookalike,
                "lookalike_id": ev.lookalike_id,
            }
            for idx, ev in enumerate(events_a)
        ],
        "events_system_b": [
            {
                "line_no": idx + 1,
                "ts_utc": _format_iso_timestamp(ev.dt),
                "raw_sha256": ev.raw_sha256,
                "is_attack": ev.is_attack,
                "incident_id": ev.incident_id,
                "stage": ev.stage,
                "is_benign_lookalike": ev.is_benign_lookalike,
                "lookalike_id": ev.lookalike_id,
            }
            for idx, ev in enumerate(events_b)
        ],
    }

    gt_file = out_path / "ground_truth.json"
    with gt_file.open("w", encoding="utf-8") as fg:
        json.dump(ground_truth, fg, indent=2)

    # 8. Create sample_logs.csv (25-row demo file matching original demo schema)
    sample_csv_path = out_path / "sample_logs.csv"
    _generate_sample_logs_csv(sample_csv_path, rng)

    summary = {
        "status": "success",
        "seed": seed,
        "total_events": total_events,
        "system_a_events": len(events_a),
        "system_b_events": len(events_b),
        "attack_events": attack_count,
        "attack_percentage": attack_pct,
        "incident_count": len(campaigns),
        "files": {
            "system_a": str(file_a),
            "system_b": str(file_b),
            "ground_truth": str(gt_file),
            "sample_csv": str(sample_csv_path),
        },
    }
    return summary


def _generate_sample_logs_csv(file_path: Path, rng: random.Random) -> None:
    """Generate a 25-row sample CSV for quick regression checks and demo testing."""
    headers = ["timestamp", "host", "user", "src_ip", "event_type", "message", "label"]
    rows = [
        # Normal rows
        ("2026-10-15T08:00:10Z", "linux-core-01", "alice", "10.0.1.55", "LOGIN_SUCCESS", "Accepted publickey for alice", "normal"),
        ("2026-10-15T08:02:15Z", "linux-core-01", "alice", "10.0.1.55", "PROCESS_START", "bash -l started by alice", "normal"),
        ("2026-10-15T08:05:00Z", "WIN-SRV-02", "charlie", "10.0.2.14", "LOGIN_SUCCESS", "Logon successful for charlie", "normal"),
        ("2026-10-15T08:07:30Z", "WIN-SRV-02", "charlie", "10.0.2.14", "FILE_ACCESS", "Opened document weekly_report.docx", "normal"),
        ("2026-10-15T08:10:00Z", "linux-core-01", "bob", "10.0.1.22", "LOGIN_SUCCESS", "Accepted password for bob", "normal"),
        ("2026-10-15T08:12:45Z", "linux-core-01", "bob", "10.0.1.22", "FILE_ACCESS", "Read configuration /etc/hosts", "normal"),
        ("2026-10-15T08:15:10Z", "WIN-SRV-02", "SYSTEM", "10.0.2.1", "PROCESS_START", "Service svchost.exe restarted", "normal"),
        ("2026-10-15T08:18:22Z", "linux-core-01", "sysadmin", "10.0.1.80", "PRIVILEGE_CHANGE", "sysadmin executed sudo apt update", "normal"),
        ("2026-10-15T08:20:00Z", "WIN-DESK-104", "david", "10.0.2.78", "LOGIN_SUCCESS", "Interactive logon david", "normal"),
        ("2026-10-15T08:25:30Z", "linux-core-01", "alice", "10.0.1.55", "NETWORK_CONNECTION", "Outbound HTTP GET /status 200", "normal"),
        ("2026-10-15T08:30:00Z", "WIN-SRV-02", "svc_app", "10.0.2.45", "PROCESS_START", "Scheduled task AppMaintenance executed", "normal"),
        ("2026-10-15T08:35:12Z", "linux-core-01", "backup_user", "10.0.1.10", "DATA_TRANSFER", "Nightly backup sent 2500000000 bytes", "normal"),
        ("2026-10-15T08:40:00Z", "WIN-DESK-104", "david", "10.0.2.78", "FILE_ACCESS", "Read presentation slides.pptx", "normal"),
        ("2026-10-15T08:45:00Z", "linux-core-01", "alice", "10.0.1.55", "LOGIN_FAILURE", "Password typo for alice from 10.0.1.55", "normal"),
        ("2026-10-15T08:45:15Z", "linux-core-01", "alice", "10.0.1.55", "LOGIN_SUCCESS", "Accepted password for alice retry", "normal"),
        # Attack campaign rows (brute-force, escalation, exfil)
        ("2026-10-15T09:00:01Z", "linux-core-01", "service_admin", "198.51.100.45", "LOGIN_FAILURE", "Failed password for service_admin", "anomalous"),
        ("2026-10-15T09:00:04Z", "linux-core-01", "service_admin", "198.51.100.45", "LOGIN_FAILURE", "Failed password for service_admin", "anomalous"),
        ("2026-10-15T09:00:08Z", "linux-core-01", "service_admin", "198.51.100.45", "LOGIN_FAILURE", "Failed password for service_admin", "anomalous"),
        ("2026-10-15T09:00:15Z", "linux-core-01", "service_admin", "198.51.100.45", "LOGIN_SUCCESS", "Accepted password for service_admin", "anomalous"),
        ("2026-10-15T09:01:00Z", "linux-core-01", "service_admin", "198.51.100.45", "PRIVILEGE_CHANGE", "service_admin executed sudo su -", "anomalous"),
        ("2026-10-15T09:02:10Z", "linux-core-01", "root", "198.51.100.45", "PROCESS_START", "auditd EXECVE netstat -ant", "anomalous"),
        ("2026-10-15T09:03:00Z", "linux-core-01", "root", "198.51.100.45", "FILE_ACCESS", "tar -czf /tmp/exfil.tgz /var/backups/users.db", "anomalous"),
        ("2026-10-15T09:04:30Z", "linux-core-01", "root", "198.51.100.45", "DATA_TRANSFER", "Outbound curl 85400000 bytes to 198.51.100.45:443", "anomalous"),
        ("2026-10-15T09:05:00Z", "linux-core-01", "root", "198.51.100.45", "FILE_DELETE", "rm -f /var/log/auth.log", "anomalous"),
        ("2026-10-15T09:10:00Z", "linux-core-01", "carol", "10.0.1.15", "LOGIN_SUCCESS", "Accepted publickey for carol", "normal"),
    ]

    with file_path.open("w", encoding="utf-8", newline="") as fc:
        writer = csv.writer(fc)
        writer.writerow(headers)
        writer.writerows(rows)
