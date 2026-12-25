#!/usr/bin/env bash
# ==============================================================================
# scripts/demo.sh - Unix / Linux / macOS Demo Script
# AI-Based Digital Forensics & Cyber Incident Reconstruction
# CSE 415 Group 13 · College of Engineering Cherthala
# ==============================================================================
set -e

PORT=${1:-5000}
CASE=${2:-demo_case}

echo "=============================================================================="
echo " AI-Based Digital Forensics & Cyber Incident Reconstruction (LogDLR)"
echo " CSE 415 Group 13 - College of Engineering Cherthala"
echo "=============================================================================="
echo ""
echo "[NOTICE] Anomalies are investigation leads, not proof of an attack."
echo "[NOTICE] Reconstructions are probable interpretations requiring human validation."
echo ""

# 1. Resolve Python
if [ -f "./venv/bin/python" ]; then
    PYTHON="./venv/bin/python"
    echo "[*] Using virtual environment Python: $PYTHON"
else
    PYTHON="python3"
    echo "[*] Using system Python: $PYTHON"
fi

# 2. Run pipeline
echo ""
echo "[*] Verifying forensic pipeline for case '$CASE'..."
$PYTHON -m forensics run-all --config configs/default.yaml --case "$CASE"

# 3. Launch Dashboard
echo ""
echo "=============================================================================="
echo " Launching Forensic Investigation Dashboard on http://127.0.0.1:$PORT"
echo " Default Investigator Credentials:"
echo "   - Username: admin         | Password: Admin123!        (Role: admin)"
echo "   - Username: investigator  | Password: Investigate123!  (Role: investigator)"
echo "   - Username: analyst       | Password: Analyst123!      (Role: analyst)"
echo " Press Ctrl+C in this terminal to stop the server."
echo "=============================================================================="
echo ""

$PYTHON -m forensics serve --config configs/default.yaml --port "$PORT"
