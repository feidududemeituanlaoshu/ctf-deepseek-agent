#!/usr/bin/env bash
set -euo pipefail

cd /app/naiwa

# Hosted mode defaults: championship config (append-only KV Cache, 3-way pipeline across Pass 1/2/3, 3h budget, unlimited-API friendly cost limits)
exec python -X utf8 run_tsecbench.py \
    --local-sandbox \
    --context-window "${NAIWA_CONTEXT_WINDOW:-0}" \
    --concurrency "${NAIWA_CONCURRENCY:-3}" \
    --t3-concurrency "${NAIWA_T3_CONCURRENCY:-3}" \
    --max-passes "${NAIWA_MAX_PASSES:-3}" \
    --run-budget-secs "${NAIWA_RUN_BUDGET_SECS:-10800}" \
    --planner-rounds "${NAIWA_PLANNER_ROUNDS:-45}" \
    --max-rounds-ext "${NAIWA_MAX_ROUNDS_EXT:-56}" \
    --task-timeout "${NAIWA_TASK_TIMEOUT:-600}" \
    --max-timeout-ext "${NAIWA_MAX_TIMEOUT_EXT:-720}" \
    --max-cost "${NAIWA_MAX_COST:-1.50}" \
    --total-budget "${NAIWA_TOTAL_BUDGET:-100.0}" \
    --difficulties "${NAIWA_DIFFICULTIES:-}" \
    --escalate-model "${NAIWA_ESCALATE_MODEL:-deepseek-v4-pro}" \
    --escalate-round "${NAIWA_ESCALATE_ROUND:-16}" \
    --vpn-check-url "${NAIWA_VPN_CHECK_URL:-}" \
    "$@"
