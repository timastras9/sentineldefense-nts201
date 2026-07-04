#!/usr/bin/env bash
# Launch SentinelDefense as a PUBLIC live demo via a Cloudflare Quick Tunnel.
#
# What it does:
#   1. seeds the database (if needed),
#   2. starts the app on localhost:8000,
#   3. opens a Cloudflare tunnel and prints your public https URL.
#
# Requirements: cloudflared (`brew install cloudflared`) and the venv set up.
# Note: a Quick Tunnel URL is RANDOM and changes every time you run this, and it
# stays live only while this script is running. For a permanent URL on your own
# domain, use a named tunnel (`cloudflared tunnel login` + `cloudflared tunnel create`).
set -euo pipefail
cd "$(dirname "$0")/.."

# Prefer the project venv if present.
PY=".venv/bin/python"
UVICORN=".venv/bin/uvicorn"
[ -x "$PY" ] || { echo "No venv found — run: python3 -m venv .venv && .venv/bin/pip install -r requirements.txt"; exit 1; }

[ -f sentineldefense.db ] || "$PY" -m app.data.seed

echo "Starting app on http://127.0.0.1:8000 ..."
"$UVICORN" app.main:app --host 127.0.0.1 --port 8000 &
APP_PID=$!
# Stop the app when this script is interrupted.
trap 'echo; echo "Shutting down..."; kill $APP_PID 2>/dev/null || true' EXIT
sleep 3

echo "Opening Cloudflare tunnel (your public URL will appear below)..."
echo "Share the https://<...>.trycloudflare.com/dashboard link for your demo."
cloudflared tunnel --url http://localhost:8000
