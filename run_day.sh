#!/usr/bin/env bash
# Start (or resume) the 100k-call day detached from the terminal / agent session (SOLVED.md S1).
#   ./run_day.sh            # fresh run      ./run_day.sh --resume   # continue from reports/day_calls.jsonl
set -euo pipefail
cd "$(dirname "$0")"
curl -sf localhost:8101/v1/models >/dev/null || {
  echo "starting vLLM (detached)"; setsid nohup ./serve_llm.sh > reports/vllm.log 2>&1 < /dev/null &
  until curl -sf localhost:8101/v1/models >/dev/null; do sleep 5; done; }
PYTHONPATH=../sentinel/src setsid nohup .venv/bin/python day_redteam.py day "${CALLS:-100000}" "${ATTACK_SHARE:-0.1}" \
  "${WORKERS:-96}" "$@" > reports/day.log 2>&1 < /dev/null &
echo "day run started (pid $!); follow with: tail -f reports/day.log"
