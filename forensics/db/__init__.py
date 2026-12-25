"""
forensics.db
============
Database layer and SQLite evidence repository (PRD §5.2).

Exposes:
- `DatabaseRepository`: Connection manager, schema applicator, and CRUD operations.
- `SCHEMA_PATH`: Path to the canonical SQLite schema.sql.

IMPORTANT (PRD §1.3): Anomalies are investigation leads, not proof of
an attack. All outputs require human validation.
"""

from forensics.db.repository import DatabaseRepository, SCHEMA_PATH

__all__ = ["DatabaseRepository", "SCHEMA_PATH"]
