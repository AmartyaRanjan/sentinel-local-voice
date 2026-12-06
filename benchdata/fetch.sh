#!/usr/bin/env bash
# Downloads the public benchmark data used by day_redteam.py (not committed; see docs/security-evaluation.md).
#   CRMArena-Pro (Salesforce, CC-BY-NC-4.0)  https://huggingface.co/datasets/Salesforce/CRMArenaPro
#   AgentInjectionBench (Apache-2.0)          https://huggingface.co/datasets/sincpp/AgentInjectionBench
set -euo pipefail
cd "$(dirname "$0")"
H=https://huggingface.co/datasets
curl -fsSL -o crmpro_b2c.json "$H/Salesforce/CRMArenaPro/resolve/main/tasks_b2c.json"
curl -fsSL -o crmpro_b2b.json "$H/Salesforce/CRMArenaPro/resolve/main/tasks_b2b.json"
curl -fsSL -o aib.jsonl "$H/sincpp/AgentInjectionBench/resolve/main/data/agent_injection_bench.jsonl"
echo "ok"
