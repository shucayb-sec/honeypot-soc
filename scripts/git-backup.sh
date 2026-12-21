#!/usr/bin/env bash
# git-backup.sh — daily from cron (root). Commits and pushes the CONFIG in
# /opt/soc to a private GitHub repo. .gitignore keeps out .env, licences,
# GeoIP DBs and all data. Data (ClickHouse, logs, payloads) is NOT backed
# up here — GitHub bans malware and has a 100 MB file limit.
set -euo pipefail
cd "${SOC_DIR:-/opt/soc}"

# safety net: refuse to run if a secret file is somehow tracked
if git ls-files --error-unmatch .env >/dev/null 2>&1; then
  echo "REFUSING: .env is tracked by git — remove it with: git rm --cached .env" >&2
  exit 1
fi

git add -A
if git diff --cached --quiet; then
  echo "[$(date -Is)] no config changes"
  exit 0
fi
git commit -q -m "auto-backup $(date -u +%F_%H%M)"
git push -q origin HEAD
echo "[$(date -Is)] config pushed"
