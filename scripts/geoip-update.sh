#!/usr/bin/env bash
# geoip-update.sh — weekly from cron (root). Downloads the latest MaxMind
# GeoLite2-City DB into /opt/soc/geoip; the API reloads it automatically within an hour.
set -euo pipefail
SOC_DIR="${SOC_DIR:-/opt/soc}"
# shellcheck disable=SC1091
set -a; source "$SOC_DIR/.env"; set +a
: "${MAXMIND_LICENSE_KEY:?set MAXMIND_LICENSE_KEY in .env}"

tmp=$(mktemp -d); trap 'rm -rf "$tmp"' EXIT
curl -sfL -m 180 -o "$tmp/geo.tgz" \
  "https://download.maxmind.com/app/geoip_download?edition_id=GeoLite2-City&license_key=${MAXMIND_LICENSE_KEY}&suffix=tar.gz"
tar -xzf "$tmp/geo.tgz" -C "$tmp"
install -m 644 "$tmp"/GeoLite2-City_*/GeoLite2-City.mmdb "$SOC_DIR/geoip/GeoLite2-City.mmdb.new"
mv -f "$SOC_DIR/geoip/GeoLite2-City.mmdb.new" "$SOC_DIR/geoip/GeoLite2-City.mmdb"   # atomic swap
echo "[$(date -Is)] GeoLite2-City updated: $(ls -lh "$SOC_DIR/geoip/GeoLite2-City.mmdb" | awk '{print $5}')"
