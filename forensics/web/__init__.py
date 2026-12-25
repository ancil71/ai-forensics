"""
forensics.web – Investigation dashboard and JSON API.

PRD Phase 10:
A usable investigator UI supporting:
- Multi-source log ingestion & integrity verification.
- Event explorer with literal substring search and pagination.
- Reconstructed incident investigation with interactive attack-path graphs and timelines.
- Investigator reviews, annotations, and permanent audit trails.
- Model architecture and PRD §4.4 evaluation disclosures.
"""

from forensics.web.app import create_app

__all__ = ["create_app"]
