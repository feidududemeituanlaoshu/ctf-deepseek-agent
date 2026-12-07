#!/usr/bin/env bash
set -euo pipefail

cd /app/naiwa

# Hosted mode defaults: 3-way concurrency, 35 rounds, 420s timeout, $0.35/task, $25 total
exec python -X utf8 run_tsecbench.py \
    --local-sandbox \
    --concurrency "${NAIWA_CONCURRENCY:-3}" \
    --planner-rounds "${NAIWA_PLANNER_ROUNDS:-35}" \
    --task-timeout "${NAIWA_TASK_TIMEOUT:-420}" \
    --max-cost "${NAIWA_MAX_COST:-0.35}" \
    --total-budget "${NAIWA_TOTAL_BUDGET:-25.0}" \
    "$@"
