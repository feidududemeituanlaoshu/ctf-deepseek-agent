#!/usr/bin/env bash
set -euo pipefail

cd /app/naiwa

# Hosted mode defaults: append-only KV Cache (context-window=0), 3-way concurrency, 45 rounds, 600s timeout
exec python -X utf8 run_tsecbench.py \
    --local-sandbox \
    --context-window "${NAIWA_CONTEXT_WINDOW:-0}" \
    --concurrency "${NAIWA_CONCURRENCY:-3}" \
    --planner-rounds "${NAIWA_PLANNER_ROUNDS:-45}" \
    --task-timeout "${NAIWA_TASK_TIMEOUT:-600}" \
    --max-cost "${NAIWA_MAX_COST:-0.45}" \
    --total-budget "${NAIWA_TOTAL_BUDGET:-25.0}" \
    "$@"
