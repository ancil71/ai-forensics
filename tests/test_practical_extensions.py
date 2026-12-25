"""
tests/test_practical_extensions.py
==================================
Tests for practical real-world parsers, operational rules, deduplicated queries,
fixed evidence upload, live unsupervised pipeline runner, and presets.
"""

from __future__ import annotations

import io
import json

import pytest

from forensics.classify.rules import RuleEngine
from forensics.db.repository import DatabaseRepository
from forensics.normalize.parsers import detect_source_type, parse_nginx_access
from forensics.web.app import create_app


def test_parse_nginx_access_and_autodetect():
    line = '185.220.101.45 - - [18/Nov/2026:09:22:00 +0000] "GET /.env HTTP/1.1" 404 162 "-" "curl/8.4.0"'
    assert detect_source_type([line]) == "nginx_access"
    parsed = parse_nginx_access(line, 1)
    assert parsed["src_ip"] == "185.220.101.45"
    assert parsed["file_path"] == "/.env"
    assert parsed["bytes"] == 162
    assert parsed["process"] == "nginx"


def test_operational_and_web_rules():
    engine = RuleEngine()
    probe_hits = engine.evaluate_event({
        "event_type": "NETWORK_CONNECTION",
        "raw_log": "GET /api/download?file=../../etc/shadow HTTP/1.1",
        "clean_message": "get api download file etc shadow http",
        "path": "/api/download?file=../../etc/shadow",
        "ts": "2026-11-18T10:00:00Z",
    })
    assert any(h.rule_id == "WEB_ATTACK_PROBE" for h in probe_hits)

    for idx in range(3):
        err_hits = engine.evaluate_event({
            "event_type": "SERVICE_ERROR",
            "host": "checkout-api-01",
            "raw_log": "POST /orders status=503 connection refused",
            "clean_message": "post orders status connection refused",
            "ts": f"2026-11-18T10:01:0{idx}Z",
        })
    assert any(h.rule_id == "SERVICE_ERROR_BURST" for h in err_hits)

    tx_hits = engine.evaluate_event({
        "event_type": "DATA_TRANSFER",
        "user": "cust_104",
        "raw_log": "high_value_transfer wire_transfer bytes=25000000",
        "clean_message": "high value transfer wire transfer bytes",
        "ts": "2026-11-18T10:05:00Z",
    })
    assert any(h.rule_id == "HIGH_RISK_ACTION" for h in tx_hits)


def test_web_upload_live_run_and_deduplication(tmp_path):
    db_path = tmp_path / "live_test.db"
    repo = DatabaseRepository(db_path)
    cfg = {
        "seed": 42,
        "paths": {
            "raw_data": str(tmp_path / "raw"),
            "outputs": str(tmp_path / "outputs"),
        },
        "window": {"size": 8, "stride": 2},
        "web": {"host": "127.0.0.1", "port": 5000, "debug": False},
    }
    app = create_app(config=cfg, db_repo=repo, test_config={"TESTING": True, "SECRET_KEY": "k"})
    client = app.test_client()

    res = client.post("/login", data={"username": "investigator", "password": "Investigate123!"}, follow_redirects=True)
    assert res.status_code == 200

    # 1. Load preset (devops_outage) and verify incidents created cleanly without ground_truth.json
    preset_res = client.post("/api/presets/devops_outage")
    assert preset_res.status_code == 200
    pdata = preset_res.get_json()
    assert pdata["success"] is True
    assert pdata["result"]["incidents_created"] >= 1

    # 2. Verify overview & events are not duplicated
    ov = client.get("/api/overview?case_id=devops_outage_rca").get_json()
    assert ov["total_events"] == 86
    assert ov["total_incidents"] >= 1

    # 3. Re-run synchronously and confirm counts stay deduplicated (not 2x)
    rerun = client.post(
        "/api/runs",
        data=json.dumps({"case_id": "devops_outage_rca", "model_choice": "logdlr", "sync": True}),
        content_type="application/json",
    )
    assert rerun.status_code == 200
    ov2 = client.get("/api/overview?case_id=devops_outage_rca").get_json()
    assert ov2["total_events"] == 86

    # 4. Upload a real nginx log via POST /api/evidence with auto-detect
    nginx_sample = "\n".join([
        f'10.0.0.5 - - [18/Nov/2026:10:00:{i:02d} +0000] "GET /home HTTP/1.1" 200 512 "-" "Mozilla/5.0"'
        for i in range(15)
    ])
    up = client.post(
        "/api/evidence",
        data={
            "case_id": "upload_case",
            "system_name": "Edge-Nginx",
            "source_type": "auto",
            "file": (io.BytesIO(nginx_sample.encode("utf-8")), "access.log"),
        },
        content_type="multipart/form-data",
    )
    assert up.status_code == 200
    up_json = up.get_json()
    assert up_json["success"] is True
    assert up_json["lines_ingested"] == 15

    # 5. Download sample log and run web_intrusion preset (2 sources) without DB lock
    s_res = client.get("/api/samples/sample_nginx.log")
    assert s_res.status_code == 200
    assert b"185.220.101.45" in s_res.data

    w_res = client.post("/api/presets/web_intrusion")
    assert w_res.status_code == 200
    assert w_res.get_json()["result"]["incidents_created"] >= 1

    # 6. Local disk path ingestion endpoint + Windows OS rule coverage
    local_log = tmp_path / "real_app.jsonl"
    local_log.write_text(
        "\n".join([
            json.dumps({"timestamp": "2026-12-26T01:00:00Z", "host": "MY-PC", "event_type": "WIN_ERROR", "message": "[EventID=1000][Error] Application Error: crash"})
            for _ in range(12)
        ]) + "\n",
        encoding="utf-8",
    )
    path_res = client.post(
        "/api/live/path",
        data=json.dumps({"path": str(local_log), "case_id": "local_disk_case", "auto_run": False}),
        content_type="application/json",
    )
    assert path_res.status_code == 200
    assert path_res.get_json()["ingest"]["total_lines"] == 12

    win_hits = RuleEngine().evaluate_event({
        "event_type": "WIN_ERROR",
        "host": "MY-PC",
        "raw_log": "[EventID=1000][Error] Application Error",
        "clean_message": "eventid error application error",
        "ts": "2026-12-26T01:00:00Z",
    })
    assert any(h.rule_id == "WINDOWS_CRITICAL_ERROR" for h in win_hits)

