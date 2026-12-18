#!/usr/bin/env bash
# Pushes sample events and metrics into a running SentinelWatch, then reads them back.
# Usage: bash scripts/smoke.sh   (env: SW_URL=http://127.0.0.1:8000  SW_KEY=dev-key-change-me)
set -euo pipefail
URL="${SW_URL:-http://127.0.0.1:8000}"
KEY="${SW_KEY:-dev-key-change-me}"
H=(-H "X-API-Key: ${KEY}" -H "Content-Type: application/json")

echo "== ready";   curl -fsS "${URL}/ready"; echo
echo "== events";  curl -fsS -X POST "${URL}/api/v1/events/batch" "${H[@]}" -d '{"events":[
  {"service":"checkout-api","level":"error","message":"Payment gateway timeout after 5000ms","region":"ap-south-1"},
  {"service":"checkout-api","level":"error","message":"Payment gateway timeout after 7311ms"},
  {"service":"auth","level":"warn","message":"User 42 failed login from 10.0.0.1"},
  {"service":"auth","level":"warn","message":"User 77 failed login from 10.0.0.9"},
  {"service":"auth","level":"info","message":"Token refreshed for user 42"}]}'; echo
echo "== metrics"; curl -fsS -X POST "${URL}/api/v1/metrics/batch" "${H[@]}" -d '{"metrics":[
  {"service":"checkout-api","name":"latency_ms","value":120},
  {"service":"checkout-api","name":"latency_ms","value":340},
  {"service":"checkout-api","name":"error_rate","value":0.07}]}'; echo
echo "== services";  curl -fsS "${URL}/api/v1/services"; echo
echo "== patterns";  curl -fsS "${URL}/api/v1/events/patterns?since=1h"; echo
echo "== series";    curl -fsS "${URL}/api/v1/metrics/series?service=checkout-api&name=latency_ms&since=15m"; echo
echo "OK - open ${URL}/docs to explore the API"
