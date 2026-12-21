#!/usr/bin/env bash
# maintenance.sh — runs daily from cron (root). Keeps the disk from filling:
#   - Cowrie rotates cowrie.json daily but never prunes -> gzip, keep 30 days
#   - Cowrie TTY session recordings -> keep 30 days
#   - porttrap.json never rotates -> rename daily, gzip, keep 30 days
#   - remove dangling Docker images
# Everything removed here is already stored in ClickHouse.
set -euo pipefail
KEEP_DAYS=30

cowrie=$(docker volume inspect -f '{{.Mountpoint}}' soc_cowrie-var)
porttrap=$(docker volume inspect -f '{{.Mountpoint}}' soc_porttrap-log)

# --- Cowrie JSON logs (Cowrie creates cowrie.json.YYYY-MM-DD at midnight) ---
find "$cowrie/log/cowrie" -name 'cowrie.json.*' ! -name '*.gz' -mtime +1 -exec gzip -9 {} \;
find "$cowrie/log/cowrie" -name 'cowrie.json.*.gz' -mtime +"$KEEP_DAYS" -delete
find "$cowrie/lib/cowrie/tty" -type f -mtime +"$KEEP_DAYS" -delete 2>/dev/null || true

# --- porttrap: rename-rotate. porttrap opens its log for every write, so the
#     next event simply creates a fresh porttrap.json. Vector keeps reading the
#     renamed file to the end (it matches porttrap*.json), so nothing is lost.
live="$porttrap/porttrap.json"
if [[ -s "$live" ]]; then
  mv "$live" "$porttrap/porttrap-$(date +%F).json"
fi
find "$porttrap" -name 'porttrap-*.json' -mtime +1 -exec gzip -9 {} \;
find "$porttrap" -name 'porttrap-*.json.gz' -mtime +"$KEEP_DAYS" -delete

docker image prune -f >/dev/null
echo "[$(date -Is)] maintenance done — disk: $(df -h / | awk 'NR==2{print $5}') used"
