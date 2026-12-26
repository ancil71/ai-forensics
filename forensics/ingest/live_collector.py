"""
forensics.ingest.live_collector – Real-world live OS & local filesystem log collector.

Captures authentic logs directly from:
1. Live Windows Event Log channels (System, Application, PowerShell, Windows Defender, Security)
   via PowerShell Get-WinEvent without synthetic or pre-baked data.
2. Any real local file or directory path on disk (server logs, app logs, exported EVTX JSON/CSV).
"""

from __future__ import annotations

import json
import logging
import subprocess
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional

from forensics.db.repository import DatabaseRepository
from forensics.ingest.ingester import ingest_file

logger = logging.getLogger(__name__)

DEFAULT_WINDOWS_CHANNELS = [
    "System",
    "Application",
    "Microsoft-Windows-PowerShell/Operational",
    "Microsoft-Windows-Windows Defender/Operational",
]


def _ps_single_quote(value: str) -> str:
    return "'" + value.replace("'", "''") + "'"


def capture_windows_event_logs(
    channels: Optional[List[str]] = None,
    max_events: int = 200,
    case_id: Optional[str] = None,
    db_repo: Optional[DatabaseRepository] = None,
    raw_dir: Path | str = "data/raw",
) -> Dict[str, Any]:
    """
    Capture real Windows Event Logs from this machine and ingest them into SQLite.
    Returns summary with per-channel counts and captured file paths.
    """
    target_channels = channels or list(DEFAULT_WINDOWS_CHANNELS)
    max_events = max(20, min(2000, int(max_events)))
    stamp = datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S")
    case_name = (case_id or f"pc_live_{stamp}").strip()

    staging_dir = Path(raw_dir) / "_live" / case_name
    staging_dir.mkdir(parents=True, exist_ok=True)

    captured_sources: List[Dict[str, Any]] = []
    skipped_channels: List[Dict[str, str]] = []
    total_events = 0

    for channel in target_channels:
        safe_slug = "".join(c if c.isalnum() else "_" for c in channel).strip("_").lower()
        out_file = staging_dir / f"win_{safe_slug}.jsonl"

        ps_script = (
            "$ErrorActionPreference = 'Stop'; "
            f"Get-WinEvent -LogName {_ps_single_quote(channel)} -MaxEvents {max_events} | "
            "Select-Object "
            "@{N='ts';E={$_.TimeCreated.ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ')}}, "
            "@{N='id';E={$_.Id}}, "
            "@{N='lvl';E={$_.LevelDisplayName}}, "
            "@{N='prov';E={$_.ProviderName}}, "
            "@{N='host';E={$_.MachineName}}, "
            "@{N='usr';E={if($_.UserId){try{$_.UserId.Translate([System.Security.Principal.NTAccount]).Value}catch{$_.UserId.Value}}else{$null}}}, "
            "@{N='msg';E={$_.Message}} | "
            "ConvertTo-Json -Compress"
        )

        proc = subprocess.run(
            ["powershell", "-NoProfile", "-NonInteractive", "-Command", ps_script],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=45,
        )

        if proc.returncode != 0:
            err_txt = (proc.stderr or proc.stdout or "Access denied or channel empty").strip().splitlines()[0]
            logger.warning("Skipping Windows channel '%s': %s", channel, err_txt)
            skipped_channels.append({"channel": channel, "reason": err_txt})
            continue

        raw_json = proc.stdout.strip()
        if not raw_json:
            skipped_channels.append({"channel": channel, "reason": "No events returned"})
            continue

        parsed = json.loads(raw_json)
        if isinstance(parsed, dict):
            parsed = [parsed]

        records: List[Dict[str, Any]] = []
        for item in parsed:
            level = str(item.get("lvl") or "Information")
            prov = str(item.get("prov") or "Windows")
            ev_id = item.get("id")
            raw_msg = " ".join(str(item.get("msg") or f"{prov} Event {ev_id}").split())
            if len(raw_msg) > 800:
                raw_msg = raw_msg[:800] + "..."
            records.append({
                "timestamp": item.get("ts") or "",
                "host": item.get("host"),
                "user": item.get("usr"),
                "process": prov,
                "event_id": ev_id,
                "level": level,
                "channel": channel,
                "event_type": f"WIN_{level.upper()}",
                "message": f"[EventID={ev_id}][Level={level}] {prov}: {raw_msg}",
            })

        records.sort(key=lambda r: r["timestamp"])
        lines = [json.dumps(r, ensure_ascii=False) for r in records]
        if not lines:
            skipped_channels.append({"channel": channel, "reason": "No events returned"})
            continue

        out_file.write_text("\n".join(lines) + "\n", encoding="utf-8")
        total_events += len(lines)

        if db_repo is not None:
            ing = ingest_file(
                file_path=out_file,
                source_type="app_jsonl",
                system_name=f"Win-{channel.split('/')[-1]}",
                case_id=case_name,
                db_repo=db_repo,
                raw_dir=raw_dir,
                notes=f"Live Windows Event Log capture from channel '{channel}'",
            )
            captured_sources.append({
                "channel": channel,
                "source_id": ing["source_id"],
                "line_count": ing["line_count"],
                "sha256": ing["file_sha256"],
            })
        else:
            captured_sources.append({
                "channel": channel,
                "file": str(out_file),
                "line_count": len(lines),
            })

    if not captured_sources:
        reasons = "; ".join(f"{s['channel']}: {s['reason']}" for s in skipped_channels)
        raise RuntimeError(f"No Windows Event Log channels could be read ({reasons}).")

    return {
        "case_id": case_name,
        "total_events": total_events,
        "captured_sources": captured_sources,
        "skipped_channels": skipped_channels,
    }


def ingest_local_path(
    target_path: Path | str,
    case_id: str,
    db_repo: DatabaseRepository,
    source_type: str = "auto",
    system_name: Optional[str] = None,
    raw_dir: Path | str = "data/raw",
    max_files: int = 10,
) -> Dict[str, Any]:
    """
    Ingest a real local log file or directory of log files directly from disk.
    """
    p = Path(target_path).expanduser()
    if not p.exists():
        raise FileNotFoundError(f"Path does not exist: {p}")

    files: List[Path]
    if p.is_file():
        files = [p]
    elif p.is_dir():
        allowed = {".log", ".txt", ".jsonl", ".json", ".csv"}
        files = sorted(
            [f for f in p.iterdir() if f.is_file() and f.suffix.lower() in allowed]
        )[:max_files]
        if not files:
            raise ValueError(f"No .log/.jsonl/.csv/.txt files found in directory: {p}")
    else:
        raise ValueError(f"Unsupported path type: {p}")

    ingested: List[Dict[str, Any]] = []
    total_lines = 0
    for f in files:
        res = ingest_file(
            file_path=f,
            source_type=source_type,
            system_name=system_name or f.stem,
            case_id=case_id,
            db_repo=db_repo,
            raw_dir=raw_dir,
            notes=f"Local path ingest from {f}",
        )
        total_lines += res["line_count"]
        ingested.append(res)

    return {
        "case_id": case_id,
        "files_ingested": len(ingested),
        "total_lines": total_lines,
        "sources": ingested,
    }


def discover_real_local_logs() -> List[Dict[str, str]]:
    """Return real log files/folders that currently exist on this machine."""
    candidates = [
        ("Windows DISM Log", Path(r"C:\Windows\Logs\DISM\dism.log")),
        ("Windows CBS Servicing Log", Path(r"C:\Windows\Logs\CBS\CBS.log")),
        ("IIS Web Logs Folder", Path(r"C:\inetpub\logs\LogFiles")),
        ("Nginx Logs Folder", Path(r"C:\nginx\logs")),
        ("Linux Auth Log", Path("/var/log/auth.log")),
        ("Linux Syslog", Path("/var/log/syslog")),
        ("Antigravity CLI Log", Path.home() / ".gemini" / "antigravity" / "cli.log"),
    ]
    live_root = Path("data/raw/_live")
    if live_root.is_dir():
        for f in sorted(live_root.rglob("*.jsonl"))[:6]:
            candidates.append((f"Captured ({f.parent.name}): {f.name}", f.resolve()))

    found: List[Dict[str, str]] = []
    seen: set[str] = set()
    for label, p in candidates:
        try:
            if p.exists():
                resolved = str(p.resolve())
                if resolved in seen:
                    continue
                seen.add(resolved)
                size_kb = f"{p.stat().st_size // 1024} KB" if p.is_file() else "Folder"
                found.append({"label": f"{label} ({size_kb})", "path": resolved})
        except OSError:
            continue
    return found
