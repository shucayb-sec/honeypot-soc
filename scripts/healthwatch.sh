#!/usr/bin/env bash
# healthwatch.sh — runs every 5 min from cron (root). Posts to Discord when:
#   - disk usage >= 80%                (v1 EC2 filled up twice)
#   - available memory < 10%
#   - any container is down / unhealthy
#   - a sensor's log hasn't changed for 30 min (v1 sensors died silently)
# Alerts fire once when a problem starts, repeat every 6h while it lasts,
# and send a "recovered" message when it clears — no spam every 5 minutes.
set -uo pipefail

SOC_DIR="${SOC_DIR:-/opt/soc}"
STATE_DIR=/var/lib/soc-healthwatch
REPEAT_SEC=$((6 * 3600))
STALE_MIN=30
CONTAINERS=(soc-cowrie soc-porttrap soc-clickhouse soc-vector soc-api soc-caddy)

# shellcheck disable=SC1091
[[ -r "$SOC_DIR/.env" ]] && set -a && source "$SOC_DIR/.env" && set +a
mkdir -p "$STATE_DIR"

post() {
  [[ -n "${DISCORD_WEBHOOK_URL:-}" ]] || { echo "$1"; return; }
  python3 -c 'import json,sys; print(json.dumps({"content": sys.argv[1]}))' "$1" |
    curl -s -m 10 -H 'Content-Type: application/json' -d @- "$DISCORD_WEBHOOK_URL" >/dev/null || true
}

# problem <key> <message>  /  ok <key> <recovery message>
problem() {
  local f="$STATE_DIR/$1" now; now=$(date +%s)
  if [[ ! -f "$f" ]] || (( now - $(cat "$f") >= REPEAT_SEC )); then
    post "🔴 [soc-vps] $2"
    echo "$now" > "$f"
  fi
}
ok() {
  local f="$STATE_DIR/$1"
  if [[ -f "$f" ]]; then post "🟢 [soc-vps] $2"; rm -f "$f"; fi
}

# --- disk ---
disk=$(df --output=pcent / | tail -1 | tr -dc '0-9')
if (( disk >= 80 )); then problem disk "Disk at ${disk}% — check \`du\` / run maintenance.sh"
else ok disk "Disk back to ${disk}%"; fi

# --- memory ---
mem_avail=$(awk '/MemTotal/{t=$2} /MemAvailable/{a=$2} END{printf "%d", a*100/t}' /proc/meminfo)
if (( mem_avail < 10 )); then problem mem "Only ${mem_avail}% memory available"
else ok mem "Memory OK (${mem_avail}% available)"; fi

# --- containers ---
for c in "${CONTAINERS[@]}"; do
  state=$(docker inspect -f '{{.State.Status}}' "$c" 2>/dev/null || echo "missing")
  health=$(docker inspect -f '{{if .State.Health}}{{.State.Health.Status}}{{end}}' "$c" 2>/dev/null || true)
  if [[ "$state" != "running" || "$health" == "unhealthy" ]]; then
    problem "ctr-$c" "Container $c is ${state}${health:+ / $health}"
  else
    ok "ctr-$c" "Container $c is running again"
  fi
done

# --- sensor log freshness (a dead sensor looks exactly like a quiet day) ---
check_fresh() {   # <key> <label> <volume> <path-inside-volume>
  local mp file
  mp=$(docker volume inspect -f '{{.Mountpoint}}' "$3" 2>/dev/null) || return
  file="$mp/$4"
  if [[ ! -f "$file" ]] || [[ -n "$(find "$file" -mmin +$STALE_MIN 2>/dev/null)" ]]; then
    problem "$1" "No new $2 events for ${STALE_MIN}+ min — sensor may be down"
  else
    ok "$1" "$2 events flowing again"
  fi
}
check_fresh fresh-cowrie   Cowrie   soc_cowrie-var   log/cowrie/cowrie.json
check_fresh fresh-porttrap porttrap soc_porttrap-log porttrap.json
