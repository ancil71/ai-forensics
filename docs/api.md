# API Documentation

This document is a stub. Full API documentation will be added in Phase 10
(Flask dashboard) and Phase 11 (evaluation + reproducibility).

## REST API Endpoints (Phase 10)

| Method | Path | Description |
|---|---|---|
| GET | `/api/overview` | Summary counters |
| GET | `/api/events` | Filtered, paginated events |
| GET | `/api/events/<id>` | Event with raw + derived data |
| GET | `/api/incidents` | Incident list |
| GET | `/api/incidents/<id>` | Detail incl. timeline, assets, breakdowns |
| GET | `/api/incidents/<id>/graph` | Attack-path graph JSON |
| POST | `/api/incidents/<id>/review` | Validate/reject/needs-more-evidence |
| POST | `/api/evidence` | Upload and ingest |
| POST | `/api/runs` | Trigger analysis pipeline |
| GET | `/api/runs/<id>` | Pipeline status |
| GET | `/api/incidents/<id>/export` | Reviewable report (HTML and JSON) |

## Python Module API

See docstrings in each module. Key public interfaces:

- `forensics.config.load_config(path)` → `dict`
- `forensics.config.config_hash(cfg)` → `str` (16-char SHA-256 prefix)
