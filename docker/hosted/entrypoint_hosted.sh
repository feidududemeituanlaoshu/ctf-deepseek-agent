#!/usr/bin/env bash
set -euo pipefail

cd /app/naiwa

# Hosted mode defaults: append-only KV Cache (context-window=0), barrier-free 3-tier pipeline + adaptive time quota + SessionMemory + T3 Best-of-2
exec python -X utf8 run_tsecbench.py \
    --local-sandbox \
    --context-window "${NAIWA_CONTEXT_WINDOW:-0}" \
    --concurrency "${NAIWA_CONCURRENCY:-3}" \
    --t3-concurrency "${NAIWA_T3_CONCURRENCY:-2}" \
    --run-budget-secs "${NAIWA_RUN_BUDGET_SECS:-10800}" \
    --planner-rounds "${NAIWA_PLANNER_ROUNDS:-45}" \
    --max-rounds-ext "${NAIWA_MAX_ROUNDS_EXT:-52}" \
    --task-timeout "${NAIWA_TASK_TIMEOUT:-600}" \
    --max-timeout-ext "${NAIWA_MAX_TIMEOUT_EXT:-660}" \
    --max-cost "${NAIWA_MAX_COST:-0.45}" \
    --total-budget "${NAIWA_TOTAL_BUDGET:-25.0}" \
    --difficulties "${NAIWA_DIFFICULTIES:-}" \
    "$@"
