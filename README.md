# Honeypot SOC

A single-VPS honeypot network with its own SOC pipeline: attackers hit fake
SSH, FTP, Telnet, Redis, Docker, database and web services; every event is
shipped into ClickHouse, scored, enriched, alerted on, and published as open
threat-intel feeds.

- **Live dashboard:** https://soc.shucayb.com
- **Public feeds:** https://api.shucayb.com/feeds/metadata (mirrored daily to
  [honeypot-threat-intel](https://github.com/shucayb-sec/honeypot-threat-intel))

> Built as a personal security-engineering lab. It runs real internet-facing
> honeypots, so read [Safety](#safety) before deploying your own.

## Architecture

```
 internet ──▶ 22 ───────────────▶ cowrie   (SSH honeypot)       ┐ honeynet
 internet ──▶ 21 23 25 2375 3306 ▶ porttrap (multi-port sensor)  ┘ (no route to data)
              5432 5900 6379 8080 9200 27017       │
                                                   │ JSON logs on volumes, mounted read-only
                                                   ▼
                                      vector ──▶ clickhouse ◀── api (FastAPI) ◀── caddy ◀── 80/443
                                      └──────── datanet: internal, no internet ─┘   frontnet
```

| Service | Role |
|---|---|
| **cowrie** | SSH honeypot: logins, commands, file downloads, TTY sessions |
| **porttrap** | Custom asyncio sensor ([`porttrap/sensor.py`](porttrap/sensor.py)) emulating FTP, Telnet, SMTP, Redis, Docker API, MySQL, PostgreSQL, VNC, HTTP, Elasticsearch, MongoDB |
| **vector** | Tails both log streams, drops non-JSON and noisy event types, batches into ClickHouse |
| **clickhouse** | Event store. Raw JSON plus materialized columns, monthly partitions, bloom filter on `src_ip` |
| **api** | FastAPI: dashboard data, risk scoring, MITRE-style command tactics, GeoIP, AbuseIPDB/VirusTotal enrichment, Discord alerts, STIX 2.1 + plaintext feeds |
| **caddy** | TLS (automatic Let's Encrypt), security headers, reverse proxy |
| **web/** | Single-file dashboard (Leaflet map, live feed, alerts, malware, credentials, IP profiles) |

Footprint on the reference host (4 vCPU / 16 GB): about 500 MB RAM for all
containers and about 12 MiB/day of ingest.

## Design decisions

These are the choices I'd talk through in an interview.

**Schema-on-read storage, schema-on-write speed.** Inserts carry only the raw
JSON line. ClickHouse extracts every field the dashboard needs as a
`MATERIALIZED` column at insert time ([`01-schema.sql`](clickhouse/init/01-schema.sql)).
The live pipeline and the history import share one definition of each field,
the full original event is always kept in `raw`, and adding a field never
needs a re-ingest of old data.

**Filter at the edge.** Vector drops non-JSON lines and seven high-volume,
low-value Cowrie event types before they reach storage, which is where most
of the cost saving over the previous Splunk setup came from.

**Isolation by network, not by trust.** The honeypots sit on their own Docker
network with no route to the data side. The only link is two log volumes,
mounted read-only into Vector. ClickHouse publishes no ports; the data
network is `internal: true` (no internet). Every container runs with
`cap_drop: ALL`, `no-new-privileges`, and a read-only root filesystem where
the image allows it.

**Safe queries.** All SQL goes through one helper that passes values as
ClickHouse query parameters (`{name:Type}`), so an IP or search term from a
URL can't inject SQL.

**Feeds that don't leak, and don't hang.** Feed output drops private and reserved ranges,
your own test traffic (`IGNORE_IPS`), and anything listed in
`FEED_EXCLUDE_IPS` (home IP, the server's own IP). Connectivity-check domains
(ipify, wikipedia, ...) are never published as malware URLs. Feed endpoints only read caches, so a request after a restart gets
a quick 503 instead of waiting minutes on enrichment lookups.

**Why ClickHouse over Splunk.** v1 ran Splunk, which needed 4 to 6 GB RAM for
about 20 MB/day of data. v2 moved to ClickHouse, imported 6.3 million
historic events, and runs the whole stack in roughly a tenth of the memory.

## Threat feeds

| Endpoint | Content |
|---|---|
| `/feeds/ips.txt` | Attacker IPv4s with risk score ≥ 45 over 7 days |
| `/feeds/ips_all.txt` | Every attacker IPv4 seen in the last `FEED_ALL_DAYS` days (default 7), no threshold |
| `/feeds/hashes.txt` | SHA-256 of captured payloads flagged by ≥ 1 VirusTotal engine |
| `/feeds/urls.txt` | Malware download URLs seen in attacker commands (never fetched by the backend) |
| `/feeds/stix` | STIX 2.1 bundle of the IP and hash indicators |
| `/feeds/metadata` | Counts, thresholds and cache ages |

## Quick start

Full step-by-step guide, including history import, firewall and cron jobs:
[DEPLOY.md](DEPLOY.md).

```bash
git clone https://github.com/shucayb-sec/honeypot-soc.git /opt/soc && cd /opt/soc
cp .env.example .env && chmod 600 .env && nano .env   # set passwords, IGNORE_IPS, FEED_EXCLUDE_IPS
mkdir -p geoip && ./scripts/geoip-update.sh             # needs MAXMIND_LICENSE_KEY
# Move your admin SSH off port 22 FIRST (Cowrie takes it). See DEPLOY.md step 2.
docker compose up -d
```

Edit the hostnames in [`caddy/Caddyfile`](caddy/Caddyfile) and
`window.__API_BASE__` in [`web/index.html`](web/index.html) to your own domain.
The dashboard can be served by Caddy (as configured) or from static hosting
such as S3 + CloudFront, pointing at the API hostname.

### Operations

| Script | Schedule | Does |
|---|---|---|
| `scripts/healthwatch.sh` | every 5 min | Discord alert on disk ≥ 80%, low memory, container down, sensor silent 30 min |
| `scripts/maintenance.sh` | daily | Compresses and prunes honeypot logs after 30 days (data stays in ClickHouse), cleans old images |
| `scripts/geoip-update.sh` | weekly | Refreshes GeoLite2-City |
| `scripts/git-backup.sh` | daily (optional) | Pushes config (never data or `.env`) to a private repo |

## Safety

- You are inviting attacks. Run this on a dedicated, disposable VPS, never on
  a machine or network you care about.
- Docker publishes ports past `ufw`. Use your provider's upstream firewall and
  restrict admin SSH to your own IP.
- Cowrie stores real malware in its volume. Don't copy it off the server
  outside a sandbox, and never commit it: GitHub bans malware.
- Check your provider's terms of service allow honeypots.

## Licence

Code: [MIT](LICENSE). Feed data in the companion repo: CC BY 4.0.

Not affiliated with the Cowrie project. Cowrie is BSD-licensed and pulled
as the upstream image; it isn't redistributed here.
