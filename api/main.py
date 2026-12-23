# main.py — Honeypot SOC API v8.2.1 (ClickHouse backend)
# ---------------------------------------------------------------------------
# All heavy endpoints served from cache. Background threads refresh on
# staggered schedules so the event store is never hit by concurrent heavy queries.
# Endpoints: dashboard, geo, alerts, live-feed, downloads (malware+VT),
# commands (tactic classification), credentials (heatmap), risk (scoring),
# trends (timeseries + top countries), threat feeds (STIX 2.1 / ips.txt /
# hashes.txt / metadata), ip profile (with incident timeline), iocs export,
# notes. v7.7.0: Discord alert bot (webhook, dedupe via posted_alerts table,
# flood collapse) — see DISCORD ALERTING section.
#
# v8.1.0: FEED_EXCLUDE_IPS keeps operator/server IPs out of public feeds.
# v8.2.0: /feeds/ips_all.txt (every attacker IP seen); feeds never block on a
#         cold cache (503 while warming), /feeds/metadata answers instantly.
# v8.2.1: hash feed deduplicated (one line per SHA-256 in txt, STIX, metadata).
# All secrets come from the environment (.env) — nothing is hardcoded.
# ---------------------------------------------------------------------------

import time
import sqlite3
import threading
import hashlib
import csv
import io
import os
import uuid
from datetime import datetime, timezone
from zoneinfo import ZoneInfo
from concurrent.futures import ThreadPoolExecutor
from typing import Optional

# Timestamps are stored/received in UTC; display them in this zone.
# "Europe/London" auto-handles BST (+1) vs GMT (+0). Change to your locale.
DISPLAY_TZ = ZoneInfo("Europe/London")

import requests
from fastapi import FastAPI, Query, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import Response
from pydantic import BaseModel

import maxminddb

requests.packages.urllib3.disable_warnings()  # noqa

# ===========================================================================
# CONFIG  — secrets/host-specific values come from the environment (.env)
# ===========================================================================
# Event store: ClickHouse (v8.0.0). Was Splunk until Nov 2026 — moved off it
# because it needed ~4-6 GB RAM for ~20 MB/day of honeypot data.
CLICKHOUSE_URL = os.environ.get("CLICKHOUSE_URL", "http://clickhouse:8123")
CLICKHOUSE_USER = os.environ.get("CLICKHOUSE_USER", "soc")
CLICKHOUSE_PASS = os.environ["CLICKHOUSE_PASSWORD"]
CLICKHOUSE_DB = "honeypot"
GEOIP_DB = os.environ.get("GEOIP_DB", "/geoip/GeoLite2-City.mmdb")

ABUSEIPDB_KEY = os.environ.get("ABUSEIPDB_KEY", "")
VT_API_KEY = os.environ.get("VT_API_KEY", "")

ENABLE_IPAPI_ASN = True
ENABLE_TOR_VPN_CLASSIFY = False

# Analyst/test traffic excluded from ALL analytics (dashboard, map, alerts,
# risk, feeds). Events stay in ClickHouse — this only filters the API's view.
IGNORE_IPS = [ip.strip() for ip in os.environ.get("IGNORE_IPS", "127.0.0.1").split(",") if ip.strip()]

# Never publish these in /feeds/* (your home IP, the honeypot's own public IP,
# monitoring hosts). Comma-separated IPs or CIDRs. IGNORE_IPS are excluded too,
# as are private/loopback/reserved addresses. Applied at the last step before
# output, so a feed can't leak them even if the analytics filter is changed.
def _parse_nets(raw: str) -> list:
    import ipaddress as _ipa
    nets = []
    for item in raw.split(","):
        item = item.strip()
        if not item:
            continue
        try:
            nets.append(_ipa.ip_network(item, strict=False))
        except ValueError:
            print(f"[config] ignoring invalid FEED_EXCLUDE_IPS entry: {item!r}")
    return nets

FEED_EXCLUDE_NETS = _parse_nets(os.environ.get("FEED_EXCLUDE_IPS", "") + "," + ",".join(IGNORE_IPS))

# --- Discord alerting (v7.7.0) ---
ENABLE_DISCORD_ALERTS = bool(os.environ.get("DISCORD_WEBHOOK_URL"))  # on when a webhook is set
DISCORD_WEBHOOK_URL = os.environ.get("DISCORD_WEBHOOK_URL", "")
DISCORD_MIN_SEVERITY = "High"   # post this severity and above
DISCORD_POLL_SEC = 60             # check for new alerts every N seconds
DISCORD_MAX_EMBEDS = 8            # individual embeds per cycle; overflow collapses
DISCORD_REALERT_SEC = 86400       # same rule+IP re-posts only after this long
DASHBOARD_URL = os.environ.get("DASHBOARD_URL", "https://soc.shucayb.com")

# Cache refresh intervals (seconds)
CACHE_TTL_DASHBOARD = 120
CACHE_TTL_ALERTS = 120
CACHE_TTL_GEO = 300
CACHE_TTL_LIVEFEED = 30
CACHE_TTL_DOWNLOADS = 300
CACHE_TTL_COMMANDS = 180
CACHE_TTL_CREDS = 180
CACHE_TTL_RISK = 240
CACHE_TTL_SERVICES = 200
CACHE_TTL_HARVEST = 300
CACHE_TTL_TRENDS = 300

# Threat feed settings (STIX 2.1 / plaintext feeds built from existing caches)
FEED_MIN_RISK = 45          # risk_score threshold for an IP to enter the feed
FEED_MIN_VT_MALICIOUS = 1   # VT engines flagging a hash before it enters the feed
FEED_IDENTITY_NAME = "shucayb.com honeypot network"
# "All attackers seen" feed: every source IP in the last N days, no risk threshold.
FEED_ALL_DAYS = int(os.environ.get("FEED_ALL_DAYS", "7"))
CACHE_TTL_ALL_IPS = 900

# ---------------------------------------------------------------------------
# URL HARVESTER — download-URL IOC logging (no fetching)
# Scans command activity from EVERY sensor (SSH/Cowrie included) for wget/curl
# payload URLs and records them as IOCs (source IP + URL) so the Malware tab
# shows what attackers tried to download — even when Cowrie didn't parse the
# command. It NEVER fetches the file, so no malware is pulled anywhere.
# ---------------------------------------------------------------------------
ENABLE_URL_HARVEST = True
HARVEST_WINDOW_DAYS = 7                # how far back to scan for download URLs

ABUSE_TTL_SEC = 24 * 3600
ASN_TTL_SEC = 7 * 24 * 3600
VT_TTL_SEC = 7 * 24 * 3600
DNS_TTL_SEC = 6 * 3600            # cache payload-host DNS resolutions
VT_LAST_CALL = 0.0
VT_MIN_INTERVAL = 16.0

# ---------------------------------------------------------------------------
# DOWNLOADS DISK FALLBACK
# Cowrie saves each captured payload to disk, named by its SHA-256. When the
# event store is missing the file_download events (e.g. after a reindex), we
# still surface every payload by reading the filenames straight off disk and
# running them through VirusTotal. Works whether the folder is local to this
# host or on a remote box reachable over SSH/SFTP.
#
#   DOWNLOADS_FALLBACK_MODE:
#     "off"    -> only use stored events (original behaviour)
#     "local"  -> read DOWNLOADS_LOCAL_DIR on this machine
#     "ssh"    -> list files on a remote host over SSH (needs paramiko)
# ---------------------------------------------------------------------------
DOWNLOADS_FALLBACK_MODE = "local"  # "off" | "local" | "ssh"
DOWNLOADS_LOCAL_DIR = os.environ.get("DOWNLOADS_LOCAL_DIR", "/cowrie-var/lib/cowrie/downloads")

# only used when DOWNLOADS_FALLBACK_MODE == "ssh"
DOWNLOADS_SSH_HOST = ""  # ssh mode unused in v2 (single host)
DOWNLOADS_SSH_PORT = 3333
DOWNLOADS_SSH_USER = "ubuntu"
DOWNLOADS_SSH_KEY = "/home/ubuntu/.ssh/honeypot.pem"  # path to private key on this host
DOWNLOADS_SSH_DIR = "/home/ubuntu/cowrie/var/lib/cowrie/downloads"

# SHA-256 filenames look like 64 hex chars; ignore tmp*/redir* helper files
import re as _re
_SHA256_RE = _re.compile(r"^[a-f0-9]{64}$")

LIVEFEED_MAX_LIMIT = 200
ALERTS_MAX = 200
GEO_MAX_POINTS = 2000
IOCS_MAX = 500
NOTES_DB_PATH = os.environ.get("NOTES_DB_PATH", "/data/notes.db")

executor = ThreadPoolExecutor(max_workers=16)

_ch = requests.Session()

# ===========================================================================
# CACHES
# ===========================================================================
dashboard_cache = {"data": None, "ts": 0.0}
alerts_cache = {"data": None, "ts": 0.0, "window": "24h"}
geo_cache = {"data": None, "ts": 0.0}
livefeed_cache = {"data": None, "ts": 0.0}
downloads_cache = {"data": None, "ts": 0.0}
commands_cache = {"data": None, "ts": 0.0}
creds_cache = {"data": None, "ts": 0.0}
risk_cache = {"data": None, "ts": 0.0}
services_cache = {"data": None, "ts": 0.0}
harvest_cache = {"data": None, "ts": 0.0}
trends_cache = {"data": None, "ts": 0.0}
all_ips_cache = {"data": None, "ts": 0.0}

abuse_cache: dict[str, dict] = {}
abuse_cache_ts: dict[str, float] = {}
asn_cache: dict[str, dict] = {}
asn_cache_ts: dict[str, float] = {}
vt_cache: dict[str, dict] = {}
vt_cache_ts: dict[str, float] = {}
dns_cache: dict[str, tuple] = {}          # host -> (ip, ts) for payload hosting lookups

# ===========================================================================
# APP
# ===========================================================================
app = FastAPI(title="Honeypot SOC API", version="8.2.1")
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)


# ===========================================================================
# HELPERS
# ===========================================================================
def base_filter() -> str:
    """WHERE fragment applied to every analytics query: hide ignored IPs."""
    return "src_ip NOT IN {ignore:Array(String)}"


def ch(sql: str, **params) -> list[dict]:
    """Run a SELECT on ClickHouse, return rows as dicts.

    Values are passed as ClickHouse query parameters ({name:Type} in the SQL),
    never pasted into the query text — user input (e.g. an IP from the URL)
    can't inject SQL. Fails fast if ClickHouse is down (5s connect timeout)."""
    query_params = {f"param_{k}": v for k, v in params.items()}
    query_params["param_ignore"] = "[" + ",".join("'" + ip.replace("'", "") + "'" for ip in IGNORE_IPS) + "]"
    resp = _ch.post(
        CLICKHOUSE_URL,
        params={
            "database": CLICKHOUSE_DB,
            "default_format": "JSON",
            "output_format_json_quote_64bit_integers": "0",
            **query_params,
        },
        data=sql.encode("utf-8"),
        auth=(CLICKHOUSE_USER, CLICKHOUSE_PASS),
        timeout=(5, 60),
    )
    if resp.status_code != 200:
        raise RuntimeError(f"ClickHouse {resp.status_code}: {resp.text[:300]}")
    return resp.json().get("data", [])


def window_sql(window: str) -> str:
    """'24h' / '7d' -> SQL time filter. The endpoints regex-validate window (^\\d+(h|d)$)."""
    n, unit = int(window[:-1]), window[-1]
    return f"ts >= now64() - INTERVAL {n} {'HOUR' if unit == 'h' else 'DAY'}"


def ep(col: str) -> str:
    """SQL for a DateTime64 as epoch seconds (float) — fmt_time() reads these."""
    return f"toFloat64(toUnixTimestamp64Milli({col}))/1000"


# --- GeoIP (replaces Splunk's `iplocation`) ---------------------------------
_geo = {"reader": None, "mtime": 0.0, "checked": 0.0, "cache": {}}


def geo_lookup(ip: str) -> dict:
    """Country/city/lat/lon for an IP from the MaxMind DB. Reloads the DB when
    geoip-update.sh replaces the file (checked at most once an hour)."""
    now = time.time()
    if now - _geo["checked"] > 3600:
        _geo["checked"] = now
        try:
            mt = os.path.getmtime(GEOIP_DB)
            if mt != _geo["mtime"]:
                _geo["reader"] = maxminddb.open_database(GEOIP_DB)
                _geo["mtime"] = mt
                _geo["cache"] = {}
        except Exception as e:
            print(f"[geoip] cannot open {GEOIP_DB}: {e}")
    if ip in _geo["cache"]:
        return _geo["cache"][ip]
    out = {"Country": "", "City": "", "lat": None, "lon": None}
    try:
        rec = _geo["reader"].get(ip) if _geo["reader"] and ip else None
        if rec:
            out["Country"] = (rec.get("country") or {}).get("names", {}).get("en", "")
            out["City"] = (rec.get("city") or {}).get("names", {}).get("en", "")
            loc = rec.get("location") or {}
            out["lat"], out["lon"] = loc.get("latitude"), loc.get("longitude")
    except Exception:
        pass
    if len(_geo["cache"]) > 200000:
        _geo["cache"] = {}
    _geo["cache"][ip] = out
    return out


def now_epoch() -> float:
    return time.time()


def _to_local(dt: datetime) -> str:
    """Render an aware datetime in DISPLAY_TZ."""
    return dt.astimezone(DISPLAY_TZ).strftime("%Y-%m-%d %H:%M:%S")


def fmt_time(val) -> str:
    try:
        if val is None or val == "":
            return "-"
        if isinstance(val, (int, float)):
            return _to_local(datetime.fromtimestamp(float(val), tz=timezone.utc))
        s = str(val).strip()
        if not s:
            return "-"
        try:
            if s.replace(".", "", 1).isdigit():
                return _to_local(datetime.fromtimestamp(float(s), tz=timezone.utc))
        except Exception:
            pass
        s = s.replace("Z", "+00:00")
        dt = datetime.fromisoformat(s)
        if dt.tzinfo is None:            # assume naive timestamps are UTC
            dt = dt.replace(tzinfo=timezone.utc)
        return _to_local(dt)
    except Exception:
        return str(val)


def cloud_provider_from_org(org: str) -> str:
    o = (org or "").lower()
    if any(k in o for k in ["amazon", "aws", "amazon.com"]):
        return "AWS"
    if any(k in o for k in ["google", "gcp", "google cloud"]):
        return "GCP"
    if any(k in o for k in ["microsoft", "azure"]):
        return "Azure"
    if "digitalocean" in o:
        return "DigitalOcean"
    if "ovh" in o:
        return "OVH"
    if "hetzner" in o:
        return "Hetzner"
    if any(k in o for k in ["linode", "akamai"]):
        return "Akamai/Linode"
    if "oracle" in o:
        return "Oracle"
    if "tencent" in o:
        return "Tencent"
    if "alibaba" in o:
        return "Alibaba"
    return "Other/ISP"


def asn_lookup_ipapi(ip: str) -> dict:
    if not ENABLE_IPAPI_ASN or not ip:
        return {"asn": None, "org": None, "isp": None, "provider": "Unknown", "source": "disabled"}

    now = now_epoch()
    if ip in asn_cache and (now - asn_cache_ts.get(ip, 0)) < ASN_TTL_SEC:
        return asn_cache[ip]

    try:
        r = requests.get(
            f"http://ip-api.com/json/{ip}",
            params={"fields": "status,message,as,org,isp,country,countryCode"},
            timeout=4,
        )
        data = r.json() if r.ok else {}
        if data.get("status") == "success":
            as_field = data.get("as") or ""
            asn = as_field.split(" ", 1)[0] if as_field.upper().startswith("AS") else None
            org = data.get("org") or None
            isp = data.get("isp") or None
            provider = cloud_provider_from_org(org or isp or "")
            out = {"asn": asn, "org": org, "isp": isp, "provider": provider,
                   "country": data.get("country"), "country_code": data.get("countryCode"),
                   "source": "ip-api"}
        else:
            out = {"asn": None, "org": None, "isp": None, "provider": "Unknown",
                   "country": None, "country_code": None, "source": "ip-api"}
    except Exception:
        out = {"asn": None, "org": None, "isp": None, "provider": "Unknown",
               "country": None, "country_code": None, "source": "ip-api"}

    asn_cache[ip] = out
    asn_cache_ts[ip] = now
    return out


def tor_vpn_classify(ip: str) -> dict:
    if not ENABLE_TOR_VPN_CLASSIFY:
        return {"tor": None, "vpn": None, "proxy": None, "source": "disabled"}
    return {"tor": None, "vpn": None, "proxy": None, "source": "unconfigured"}


def check_ip_reputation(ip: str) -> dict:
    if not ip:
        return {"score": 0, "label": "Unknown", "color": "secondary", "source": "disabled"}

    now = now_epoch()
    if ip in abuse_cache and (now - abuse_cache_ts.get(ip, 0)) < ABUSE_TTL_SEC:
        return abuse_cache[ip]

    if not ABUSEIPDB_KEY:
        rep = {"score": 0, "label": "Unknown", "color": "secondary", "source": "disabled"}
        abuse_cache[ip] = rep
        abuse_cache_ts[ip] = now
        return rep

    try:
        r = requests.get(
            "https://api.abuseipdb.com/api/v2/check",
            headers={"Key": ABUSEIPDB_KEY, "Accept": "application/json"},
            params={"ipAddress": ip, "maxAgeInDays": 90},
            timeout=6,
        )
        if r.status_code == 200:
            score = int(r.json()["data"].get("abuseConfidenceScore", 0))
            if score >= 70:
                rep = {"score": score, "label": "Malicious", "color": "danger", "source": "abuseipdb"}
            elif score >= 20:
                rep = {"score": score, "label": "Suspicious", "color": "warning", "source": "abuseipdb"}
            else:
                rep = {"score": score, "label": "Clean", "color": "success", "source": "abuseipdb"}
        else:
            rep = {"score": 0, "label": "Unknown", "color": "secondary", "source": "abuseipdb"}
    except Exception:
        rep = {"score": 0, "label": "Unknown", "color": "secondary", "source": "abuseipdb"}

    abuse_cache[ip] = rep
    abuse_cache_ts[ip] = now
    return rep


def enrich_ip(ip: str) -> dict:
    return {
        "reputation": check_ip_reputation(ip),
        "asn": asn_lookup_ipapi(ip),
        "torvpn": tor_vpn_classify(ip),
    }


def virustotal_lookup_hash(file_hash: str) -> dict:
    """Lookup a file hash on VirusTotal. Rate-limited and cached 7 days."""
    global VT_LAST_CALL

    empty = {
        "found": False, "malicious": 0, "suspicious": 0, "undetected": 0,
        "harmless": 0, "popular_threat_label": None, "meaningful_name": None,
        "last_analysis_date": None, "source": "disabled",
    }

    if not file_hash or file_hash == "-":
        return empty

    now = now_epoch()
    if file_hash in vt_cache and (now - vt_cache_ts.get(file_hash, 0)) < VT_TTL_SEC:
        return vt_cache[file_hash]

    if not VT_API_KEY:
        out = dict(empty)
        vt_cache[file_hash] = out
        vt_cache_ts[file_hash] = now
        return out

    if now - VT_LAST_CALL < VT_MIN_INTERVAL:
        return dict(empty, source="rate_limited_local")

    VT_LAST_CALL = now

    try:
        r = requests.get(
            f"https://www.virustotal.com/api/v3/files/{file_hash}",
            headers={"x-apikey": VT_API_KEY, "accept": "application/json"},
            timeout=8,
        )
        if r.status_code == 200:
            attrs = r.json().get("data", {}).get("attributes", {})
            stats = attrs.get("last_analysis_stats", {}) or {}
            out = {
                "found": True,
                "malicious": int(stats.get("malicious", 0)),
                "suspicious": int(stats.get("suspicious", 0)),
                "undetected": int(stats.get("undetected", 0)),
                "harmless": int(stats.get("harmless", 0)),
                "popular_threat_label": (attrs.get("popular_threat_classification") or {}).get("suggested_threat_label"),
                "meaningful_name": attrs.get("meaningful_name"),
                "last_analysis_date": fmt_time(attrs.get("last_analysis_date")),
                "source": "virustotal",
            }
        elif r.status_code == 404:
            out = dict(empty, source="virustotal")
        elif r.status_code == 429:
            out = dict(empty, source="rate_limited")
        else:
            out = dict(empty, source="virustotal_error")
    except Exception:
        out = dict(empty, source="virustotal_error")

    vt_cache[file_hash] = out
    vt_cache_ts[file_hash] = now
    return out


def event_label(eventid: str) -> str:
    mapping = {
        "cowrie.session.connect": "Connect",
        "cowrie.login.failed": "Login Failed",
        "cowrie.login.success": "Login Success",
        "cowrie.command.input": "Command",
        "cowrie.session.file_download": "File Download",
        "cowrie.client.kex": "SSH KEX",
    }
    return mapping.get(eventid, eventid or "-")


def feed_event_label(eventid: str, service: str) -> str:
    """Protocol-aware label so an HTTP request isn't shown as a shell 'Command'."""
    if eventid == "cowrie.command.input":
        s = (service or "").lower()
        if s in ("http", "http-alt", "elastic", "docker"):
            return "HTTP Request"
        if s == "ftp":
            return "FTP Command"
        if s == "redis":
            return "Redis Command"
        if s in ("mysql", "postgres", "mongodb", "vnc", "smtp"):
            return "Probe"
        return "Command"          # ssh / telnet shell
    return event_label(eventid)


def _is_http_line(c: str) -> bool:
    verbs = ("get ", "post ", "head ", "put ", "delete ", "options ", "patch ", "trace ")
    return c.startswith(verbs) or "http/1." in c or "http/2" in c


def classify_command(cmd: str) -> str:
    """Bucket an attacker command/request into a MITRE-ish tactic."""
    c = (cmd or "").lower().strip()
    # web requests (from the HTTP sensors) get their own bucket, not "Other"
    if _is_http_line(c):
        return "Web / HTTP"
    # redis payload-planting chain
    if any(k in c for k in ["config set", "slaveof", "replicaof"]):
        return "Persistence"
    # ftp file ops
    if c.startswith(("stor ", "mkd ", "appe ")):
        return "Download / Ingress"
    if c.startswith(("retr ", "list", "nlst", "cwd ", "syst", "pwd")):
        return "Discovery"
    if any(k in c for k in ["wget", "curl", "tftp", "ftpget"]):
        return "Download / Ingress"
    if any(k in c for k in ["chmod", "chattr", "./", "sh ", "bash", "perl", "python"]):
        return "Execution"
    if any(k in c for k in ["rm ", "history -c", "> /var/log", "unset"]):
        return "Defense Evasion"
    if any(k in c for k in ["cat /etc/passwd", "cat /etc/shadow", "whoami", "id", "uname", "cat /proc"]):
        return "Discovery"
    if any(k in c for k in ["crontab", "systemctl", "rc.local", ".ssh/authorized_keys", "nohup"]):
        return "Persistence"
    if any(k in c for k in ["iptables", "kill", "pkill", "service "]):
        return "Impact"
    if any(k in c for k in ["free", "lscpu", "nproc", "cat /proc/cpuinfo", "top"]):
        return "Recon / Sysinfo"
    return "Other"


def sql_noisy() -> str:
    """NOISY_EVENTIDS as a ClickHouse Array(String) literal for a query parameter."""
    return "[" + ",".join("'" + e + "'" for e in sorted(NOISY_EVENTIDS)) + "]"


# ===========================================================================
# NOTES DB
# ===========================================================================
def notes_db_init():
    con = sqlite3.connect(NOTES_DB_PATH)
    cur = con.cursor()
    cur.execute("""
        CREATE TABLE IF NOT EXISTS notes (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            created_ts REAL NOT NULL,
            ip TEXT,
            session TEXT,
            author TEXT,
            note TEXT NOT NULL
        )
    """)
    # download URLs seen in attacker commands (logged as IOCs, never fetched)
    cur.execute("""
        CREATE TABLE IF NOT EXISTS captured_urls (
            url TEXT PRIMARY KEY,
            src_ip TEXT,
            hits INTEGER NOT NULL DEFAULT 1,
            first_ts REAL NOT NULL,
            last_ts REAL NOT NULL
        )
    """)
    con.commit()
    con.close()


def notes_db_add(ip, session, author, note):
    con = sqlite3.connect(NOTES_DB_PATH)
    cur = con.cursor()
    cur.execute(
        "INSERT INTO notes (created_ts, ip, session, author, note) VALUES (?, ?, ?, ?, ?)",
        (now_epoch(), ip, session, author, note),
    )
    con.commit()
    con.close()


def notes_db_list(ip=None, session=None, limit=50):
    con = sqlite3.connect(NOTES_DB_PATH)
    con.row_factory = sqlite3.Row
    cur = con.cursor()
    sql = "SELECT id, created_ts, ip, session, author, note FROM notes WHERE 1=1"
    params = []
    if ip:
        sql += " AND ip=?"
        params.append(ip)
    if session:
        sql += " AND session=?"
        params.append(session)
    sql += " ORDER BY created_ts DESC LIMIT ?"
    params.append(int(limit))
    cur.execute(sql, params)
    rows = []
    for r in cur.fetchall():
        d = dict(r)
        d["created"] = fmt_time(d.get("created_ts"))
        rows.append(d)
    con.close()
    return rows


notes_db_init()


# ===========================================================================
# URL HARVESTER  (logs download-command URLs as IOCs — never fetches them)
# ===========================================================================
def captured_url_upsert(url, src_ip):
    now = now_epoch()
    con = sqlite3.connect(NOTES_DB_PATH)
    try:
        con.execute(
            "INSERT INTO captured_urls (url, src_ip, hits, first_ts, last_ts) "
            "VALUES (?, ?, 1, ?, ?) "
            "ON CONFLICT(url) DO UPDATE SET hits=hits+1, last_ts=excluded.last_ts, "
            "src_ip=COALESCE(captured_urls.src_ip, excluded.src_ip)",
            (url, src_ip, now, now),
        )
        con.commit()
    finally:
        con.close()


def captured_url_list():
    con = sqlite3.connect(NOTES_DB_PATH)
    con.row_factory = sqlite3.Row
    try:
        cur = con.execute(
            "SELECT url, src_ip, hits, last_ts FROM captured_urls "
            "ORDER BY last_ts DESC LIMIT 500")
        # Filter at read time so junk already in the DB (e.g. http://x/y,
        # 127.0.0.1 from testing) never reaches the malware tab or the feeds.
        return [dict(r) for r in cur.fetchall() if _valid_ioc_url(r["url"])]
    finally:
        con.close()


import ipaddress
from urllib.parse import urlparse

# Private / loopback / link-local / reserved ranges — a URL pointing here is
# test noise or an attacker referencing the honeypot itself, never a real
# malware host. Kept out of the IOC feed so /feeds/urls.txt stays trustworthy.
def _is_public_host(host: str) -> bool:
    if not host:
        return False
    try:
        ip = ipaddress.ip_address(host)
        return not (ip.is_private or ip.is_loopback or ip.is_link_local
                    or ip.is_reserved or ip.is_multicast or ip.is_unspecified)
    except ValueError:
        # not an IP → must look like a real domain (has a dot + a TLD-ish tail)
        h = host.strip(".")
        if "." not in h:
            return False                      # "x", "localhost", bare labels
        tld = h.rsplit(".", 1)[-1]
        return len(tld) >= 2 and tld.isalpha()


# Domains botnets hit to test connectivity / discover their public IP. They are
# NOT payloads — listing them as malware (or publishing them as IOCs) is wrong.
CONNECTIVITY_CHECK_HOSTS = {
    "wikipedia.org", "www.wikipedia.org", "computerhistory.org",
    "www.computerhistory.org", "api.ipify.org", "ipify.org", "ifconfig.me",
    "icanhazip.com", "ipinfo.io", "checkip.amazonaws.com", "ip-api.com",
    "google.com", "www.google.com", "bing.com", "www.bing.com",
    "msftconnecttest.com", "www.msftconnecttest.com", "captive.apple.com",
    "detectportal.firefox.com", "cloudflare.com", "www.cloudflare.com",
    "example.com", "www.example.com", "baidu.com", "www.baidu.com",
}


def url_host(url: str) -> str:
    try:
        h = (urlparse(url).hostname or "").lower()
        return h
    except Exception:
        return ""


def is_connectivity_check(url: str) -> bool:
    return url_host(url) in CONNECTIVITY_CHECK_HOSTS


def host_attribution(url: str) -> dict:
    """Where is this payload hosted? Resolve the URL host and enrich with
    ASN/provider/country so the console can show 'Alibaba', 'AWS', etc.
    Uses the existing ip-api cache; domains are resolved once and cached."""
    host = url_host(url)
    if not host:
        return {}
    ip = None
    try:
        ipaddress.ip_address(host)
        ip = host
    except ValueError:
        cached = dns_cache.get(host)
        now = now_epoch()
        if cached and (now - cached[1]) < DNS_TTL_SEC:
            ip = cached[0]
        else:
            try:
                import socket
                socket.setdefaulttimeout(3)
                ip = socket.gethostbyname(host)
            except Exception:
                ip = None
            dns_cache[host] = (ip, now)
    if not ip:
        return {"host": host, "host_ip": None}
    asn = asn_lookup_ipapi(ip)
    return {
        "host": host,
        "host_ip": ip,
        "host_provider": asn.get("provider"),
        "host_org": asn.get("org"),
        "host_asn": asn.get("asn"),
        "host_country": asn.get("country"),
    }


def _valid_ioc_url(url: str) -> bool:
    try:
        p = urlparse(url)
        if p.scheme not in ("http", "https") or not p.hostname:
            return False
        return _is_public_host(p.hostname)
    except Exception:
        return False


def _harvest_extract_urls(text: str) -> list[str]:
    urls = []
    for tok in (text or "").replace("'", " ").replace('"', " ").split():
        if tok.startswith(("http://", "https://")):
            tok = tok.rstrip(";|&)>`<").rstrip()
            if tok and tok not in urls and _valid_ioc_url(tok):
                urls.append(tok)
    return urls


def build_harvest() -> list[dict]:
    """Scan recent download commands from all sensors; log the URLs as IOCs.
    Never fetches anything — no malware is pulled anywhere."""
    if not ENABLE_URL_HARVEST:
        return captured_url_list()

    rows = ch(f"""
        SELECT input, argMax(src_ip, ts) AS last_ip, {ep("max(ts)")} AS last_seen
        FROM events
        WHERE {base_filter()} AND ts >= now64() - INTERVAL {HARVEST_WINDOW_DAYS} DAY
          AND eventid = 'cowrie.command.input'
          AND (position(input, 'http://') > 0 OR position(input, 'https://') > 0)
        GROUP BY input ORDER BY last_seen DESC LIMIT 300""")

    for r in rows:
        for url in _harvest_extract_urls(r.get("input", "")):
            captured_url_upsert(url, r.get("last_ip", "-") or "-")

    return captured_url_list()


# ===========================================================================
# DATA BUILDERS (called by background threads)
# ===========================================================================
NOISY_EVENTIDS = {
    "cowrie.session.closed",
    "cowrie.client.version",
    "cowrie.client.kex",
    "cowrie.client.size",
    "cowrie.session.params",
    "cowrie.log.open",
    "cowrie.log.closed",
}


def build_geo() -> list[dict]:
    rows = ch(f"""
        SELECT src_ip, count() AS Connections
        FROM events WHERE {base_filter()} AND src_ip != ''
        GROUP BY src_ip ORDER BY Connections DESC LIMIT {{lim:UInt32}}""", lim=GEO_MAX_POINTS)
    for r in rows:
        r.update(geo_lookup(r["src_ip"]))
    return rows


def build_dashboard() -> dict:
    bf = base_filter()
    today0 = "toStartOfDay(now())"
    k = ch(f"""
        SELECT
            countIf(ts >= {today0})                                              AS today,
            countIf(ts >= {today0} - INTERVAL 1 DAY AND ts < {today0})           AS yesterday,
            count()                                                              AS total,
            uniqExact(src_ip)                                                    AS uniq,
            countIf(ts >= {today0} AND eventid = 'cowrie.session.file_download') AS dl_today,
            countIf(ts >= {today0} AND eventid = 'cowrie.login.success')         AS logins_today
        FROM events WHERE {bf}""")[0]

    top_ips = ch(f"""
        SELECT src_ip, count() AS Connections
        FROM events WHERE {bf} AND src_ip != '' AND ts >= {today0}
        GROUP BY src_ip ORDER BY Connections DESC LIMIT 10""")

    ips_today = ch(f"""SELECT DISTINCT src_ip FROM events
                       WHERE {bf} AND src_ip != '' AND ts >= {today0}""")
    country_count = len({geo_lookup(r["src_ip"])["Country"] for r in ips_today} - {""})

    # sources whose first-ever event landed today (new vs returning attackers)
    new_today = ch(f"""
        SELECT count() AS c FROM (
            SELECT src_ip, min(ts) AS first FROM events
            WHERE {bf} AND src_ip != '' GROUP BY src_ip HAVING first >= {today0})""")[0]["c"]

    t = int(k["today"])
    y = max(int(k["yesterday"]), 1)
    change_pct = round(((t - y) / y) * 100, 1)

    return {
        "summary": {
            "attacks_today": t,
            "change_pct": change_pct,
            "attack_rate": f"1 every {round(86400 / max(t, 1))}s",
            "total_attacks": int(k["total"]),
            "unique_ips": int(k["uniq"]),
            "countries": country_count,
            "top_ip": top_ips[0]["src_ip"] if top_ips else "-",
            "downloads_today": int(k["dl_today"]),
            "logins_today": int(k["logins_today"]),
            "new_sources_today": int(new_today),
            "map_window": "all",
        },
        "charts": {"ips": top_ips},
    }


def build_alerts(window: str) -> list[dict]:
    bf = f"{base_filter()} AND {window_sql(window)}"

    spray = ch(f"""
        SELECT src_ip, count() AS attempts, uniqExact(username) AS users, {ep("max(ts)")} AS last_seen
        FROM events WHERE {bf} AND eventid = 'cowrie.login.failed'
        GROUP BY src_ip HAVING attempts > 20 AND users > 5
        ORDER BY attempts DESC LIMIT 50""")
    brute = ch(f"""
        SELECT src_ip, count() AS attempts, uniqExact(username) AS users, {ep("max(ts)")} AS last_seen
        FROM events WHERE {bf} AND eventid = 'cowrie.login.failed'
        GROUP BY src_ip HAVING attempts > 30 AND users <= 2
        ORDER BY attempts DESC LIMIT 50""")
    # Only the real SSH honeypot (Cowrie) treats a success as Critical. The
    # porttrap sensors accept every login by design (they set `service`), so
    # excluding them keeps this alert meaningful instead of a wall of successes.
    success = ch(f"""
        SELECT src_ip, username, count() AS successes, {ep("max(ts)")} AS last_seen
        FROM events WHERE {bf} AND eventid = 'cowrie.login.success' AND service = ''
        GROUP BY src_ip, username ORDER BY successes DESC LIMIT 50""")
    downloads = ch(f"""
        SELECT src_ip, count() AS downloads, {ep("max(ts)")} AS last_seen
        FROM events WHERE {bf} AND eventid = 'cowrie.session.file_download'
        GROUP BY src_ip ORDER BY downloads DESC LIMIT 50""")
    # Scripted intrusion: source runs a command within 60s of its first
    # connection in the window — human operators don't move that fast.
    scripted = ch(f"""
        SELECT src_ip, n AS events,
               round((toUnixTimestamp64Milli(first_cmd) - toUnixTimestamp64Milli(first_seen)) / 1000, 1) AS latency_s,
               {ep("first_cmd")} AS last_seen
        FROM (
            SELECT src_ip, min(ts) AS first_seen,
                   minIf(ts, eventid = 'cowrie.command.input') AS first_cmd,
                   countIf(eventid = 'cowrie.command.input') AS ncmd,
                   count() AS n
            FROM events WHERE {bf} GROUP BY src_ip)
        WHERE ncmd > 0 AND latency_s < 60
        ORDER BY last_seen DESC LIMIT 50""")

    combined = []

    def add(rows, alert, severity):
        for r in rows:
            combined.append({
                "time": fmt_time(r.get("last_seen")),
                "ip": r.get("src_ip", "-"),
                "alert": alert,
                "severity": severity,
                "evidence": {k: r.get(k) for k in ("attempts", "users", "successes", "downloads", "latency_s", "events") if k in r},
            })

    add(spray, "Credential Spray", "High")
    add(brute, "Brute Force", "Medium")
    add(success, "Login Success", "Critical")
    add(downloads, "File Download", "High")
    add(scripted, "Scripted Intrusion", "High")

    sev_rank = {"Critical": 4, "High": 3, "Medium": 2, "Low": 1}
    combined.sort(key=lambda x: (sev_rank.get(x["severity"], 0), x["time"]), reverse=True)
    return combined[:ALERTS_MAX]


def build_livefeed() -> list[dict]:
    head_n = 60
    # Feed shows meaningful actions only. Bare connects are dropped (every HTTP
    # request opens a new connection, so they're the bulk of the noise);
    # favicon requests are browser/scanner chatter. Connects still power the
    # map, Attack Surface and KPIs.
    rows = ch(f"""
        SELECT {ep("ts")} AS _time, src_ip, eventid, username, password, input,
               url, outfile, shasum, service, protocol, dst_port
        FROM events
        WHERE {base_filter()} AND ts >= now64() - INTERVAL 6 HOUR
          AND eventid IN ('cowrie.login.failed', 'cowrie.login.success',
                          'cowrie.command.input', 'cowrie.session.file_download')
          AND position(input, 'favicon.ico') = 0
        ORDER BY ts DESC LIMIT {head_n}""")

    out = []
    for r in rows:
        ip = r.get("src_ip", "")
        enr = enrich_ip(ip)
        g = geo_lookup(ip)
        location = ", ".join([x for x in [g["City"], g["Country"]] if x]) or "-"
        ev = r.get("eventid") or "-"
        is_login = ev.startswith("cowrie.login.")
        user = (r.get("username") or "-") if is_login else "-"
        pwd = (r.get("password") or "-") if is_login else "-"
        if ev == "cowrie.command.input":
            cmd = r.get("input") or "-"
        elif is_login:
            cmd = f"{user} / {pwd}"
        elif ev == "cowrie.session.file_download":
            cmd = r.get("url") or r.get("outfile") or r.get("shasum") or "download"
        else:
            cmd = "-"
        svc = r.get("service") or r.get("protocol") or "ssh"
        if svc == "http-alt":
            svc = "http"
        port = str(r.get("dst_port") or "2222")
        if svc == "ssh" and port == "2222":     # cowrie listens on 2222, exposed as 22
            port = "22"
        out.append({
            "time": fmt_time(r.get("_time")),
            "ip": ip or "-",
            "location": location,
            "event": feed_event_label(ev, svc),
            "eventid": ev,
            "service": svc,
            "port": port,
            "user": user,
            "password": pwd,
            "command": cmd,
            "enrichment": enr,
        })
    return out


def _verdict_from_vt(vt: Optional[dict]):
    """Map a VirusTotal result to a (label, color) verdict pair."""
    verdict, verdict_color = "Unknown", "secondary"
    if vt and vt.get("found"):
        mal = vt.get("malicious", 0)
        if mal >= 5:
            verdict, verdict_color = f"Malicious · {mal} engines", "danger"
        elif mal >= 1 or vt.get("suspicious", 0) >= 1:
            verdict, verdict_color = f"Suspicious · {mal} engines", "warning"
        else:
            verdict, verdict_color = "Clean", "success"
    elif vt and vt.get("source") == "virustotal":
        verdict, verdict_color = "Not in VT", "info"
    elif vt and "rate_limited" in (vt.get("source") or ""):
        verdict, verdict_color = "Queued", "secondary"
    return verdict, verdict_color


def list_disk_payloads() -> list[dict]:
    """Return [{shasum, mtime}] for every SHA-256-named payload on disk.

    Uses local filesystem or a remote host over SSH depending on
    DOWNLOADS_FALLBACK_MODE. Never raises — returns [] on any error.
    """
    mode = DOWNLOADS_FALLBACK_MODE
    if mode == "off":
        return []

    if mode == "local":
        try:
            out = []
            for name in os.listdir(DOWNLOADS_LOCAL_DIR):
                if not _SHA256_RE.match(name):
                    continue
                try:
                    mt = os.path.getmtime(os.path.join(DOWNLOADS_LOCAL_DIR, name))
                except Exception:
                    mt = 0.0
                out.append({"shasum": name, "mtime": mt})
            return out
        except Exception as e:
            print(f"[downloads] local listdir error: {e}")
            return []

    if mode == "ssh":
        try:
            import paramiko  # optional dependency; only needed in ssh mode
        except Exception:
            print("[downloads] ssh mode needs paramiko: pip install paramiko")
            return []
        try:
            client = paramiko.SSHClient()
            client.set_missing_host_key_policy(paramiko.AutoAddPolicy())
            client.connect(
                hostname=DOWNLOADS_SSH_HOST,
                port=DOWNLOADS_SSH_PORT,
                username=DOWNLOADS_SSH_USER,
                key_filename=DOWNLOADS_SSH_KEY,
                timeout=8,
            )
            sftp = client.open_sftp()
            out = []
            for attr in sftp.listdir_attr(DOWNLOADS_SSH_DIR):
                name = attr.filename
                if not _SHA256_RE.match(name):
                    continue
                out.append({"shasum": name, "mtime": float(getattr(attr, "st_mtime", 0) or 0)})
            sftp.close()
            client.close()
            return out
        except Exception as e:
            print(f"[downloads] ssh list error: {e}")
            return []

    return []


def build_downloads() -> list[dict]:
    rows = ch(f"""
        SELECT src_ip, url, outfile, shasum, count() AS times, {ep("max(ts)")} AS last_seen
        FROM events WHERE {base_filter()} AND eventid = 'cowrie.session.file_download'
        GROUP BY src_ip, url, outfile, shasum ORDER BY last_seen DESC LIMIT 200""")
    for r in rows:   # missing fields come back as '' — show them as '-' like before
        for f in ("src_ip", "url", "outfile", "shasum"):
            r[f] = r.get(f) or "-"

    # index event rows by shasum so we can enrich disk-only payloads later
    by_hash: dict[str, dict] = {}
    out = []
    for r in rows:
        shasum = r.get("shasum", "-")
        vt = virustotal_lookup_hash(shasum) if shasum and shasum != "-" else None
        verdict, verdict_color = _verdict_from_vt(vt)

        url = r.get("url", "-")
        conn_check = is_connectivity_check(url)
        if conn_check and verdict in ("Unknown", "Not in VT"):
            verdict, verdict_color = "Connectivity check", "secondary"
        entry = {
            "time": fmt_time(r.get("last_seen")),
            "src_ip": r.get("src_ip", "-"),
            "url": url,
            "outfile": r.get("outfile", "-"),
            "shasum": shasum,
            "times_seen": int(r.get("times", 1)),
            "verdict": verdict,
            "verdict_color": verdict_color,
            "virustotal": vt,
            "connectivity_check": conn_check,
            "hosting": host_attribution(url) if url and url != "-" else {},
            "source": "events",
        }
        out.append(entry)
        if shasum and shasum != "-":
            by_hash[shasum] = entry

        if vt and vt.get("source") == "virustotal":
            time.sleep(1)

    # ---- harvester: download URLs seen in commands, logged as IOCs (SSH incl.) ----
    # Not fetched — so no hash/VirusTotal, just the source IP + URL an attacker
    # tried to pull. Skip any URL already covered by a real captured payload.
    known_urls = {e.get("url") for e in out if e.get("url") and e.get("url") != "-"}
    for c in captured_url_list():
        url = c.get("url")
        if not url or url in known_urls:
            continue
        conn_check = is_connectivity_check(url)
        out.append({
            "time": fmt_time(c.get("last_ts")),
            "src_ip": c.get("src_ip", "-") or "-",
            "url": url,
            "outfile": "-",
            "shasum": "-",
            "times_seen": int(c.get("hits", 1) or 1),
            "verdict": "Connectivity check" if conn_check else "URL only · not fetched",
            "verdict_color": "info" if conn_check else "secondary",
            "virustotal": None,
            "connectivity_check": conn_check,
            "hosting": host_attribution(url),
            "source": "url-ioc",
        })

    # ---- disk fallback: add any payload on disk with no matching event ----
    disk = list_disk_payloads()
    added = 0
    for d in disk:
        shasum = d["shasum"]
        if shasum in by_hash:
            continue  # already covered by an event
        vt = virustotal_lookup_hash(shasum)
        verdict, verdict_color = _verdict_from_vt(vt)
        out.append({
            "time": fmt_time(d.get("mtime")) if d.get("mtime") else "-",
            "src_ip": "-",              # not known from filename alone
            "url": "-",
            "outfile": shasum,
            "shasum": shasum,
            "times_seen": 1,
            "verdict": verdict,
            "verdict_color": verdict_color,
            "virustotal": vt,
            "source": "disk",
        })
        added += 1
        if vt and vt.get("source") == "virustotal":
            time.sleep(1)

    if added:
        print(f"[downloads] added {added} payloads from disk fallback")

    # newest first; entries without a time sink to the bottom
    out.sort(key=lambda x: x.get("time") or "", reverse=True)
    return out


def build_commands() -> dict:
    # Protocol handshakes aren't attacker commands: every VNC scanner sends
    # "RFB 003.00x", and FTP clients send PASV/TYPE/etc. to set up transfers.
    # Left in, they were ~2.7M of the "commands" and buried the real ones.
    rows = ch(f"""
        SELECT input, count() AS hits, uniqExact(src_ip) AS ips
        FROM events WHERE {base_filter()} AND eventid = 'cowrie.command.input'
          AND service != 'vnc'
          AND NOT match(input, '^RFB \\d{{3}}\\.\\d{{3}}')
          AND upper(trim(BOTH ' ' FROM input)) NOT IN
              ('PASV', 'EPSV', 'TYPE I', 'TYPE A', 'NOOP', 'QUIT', 'FEAT', 'SYST', 'OPTS UTF8 ON')
        GROUP BY input ORDER BY hits DESC LIMIT 60""")

    commands = []
    tactic_counts: dict[str, int] = {}
    for r in rows:
        cmd = r.get("input", "-")
        hits = int(r.get("hits", 0))
        tactic = classify_command(cmd)
        tactic_counts[tactic] = tactic_counts.get(tactic, 0) + hits
        commands.append({
            "command": cmd,
            "hits": hits,
            "unique_ips": int(r.get("ips", 0)),
            "tactic": tactic,
        })

    tactics = [{"tactic": k, "count": v} for k, v in
               sorted(tactic_counts.items(), key=lambda x: x[1], reverse=True)]

    # tactics stay computed from the full set; only the top 10 commands are shown
    return {"commands": commands[:10], "tactics": tactics}


def build_creds() -> dict:
    # include both failed and accepted logins so creds captured by the interactive
    # sensors (telnet/redis log success) still appear in the heatmaps
    where = f"{base_filter()} AND eventid IN ('cowrie.login.failed', 'cowrie.login.success')"
    usernames = ch(f"""SELECT username, count() AS attempts FROM events WHERE {where}
                       GROUP BY username ORDER BY attempts DESC LIMIT 25""")
    passwords = ch(f"""SELECT password, count() AS attempts FROM events WHERE {where}
                       GROUP BY password ORDER BY attempts DESC LIMIT 25""")
    combos = ch(f"""SELECT username, password, count() AS attempts FROM events WHERE {where}
                    GROUP BY username, password ORDER BY attempts DESC LIMIT 25""")

    return {
        "usernames": [{"value": r.get("username", "-"), "attempts": int(r.get("attempts", 0))} for r in usernames],
        "passwords": [{"value": r.get("password", "-"), "attempts": int(r.get("attempts", 0))} for r in passwords],
        "combos": [{"username": r.get("username", "-"), "password": r.get("password", "-"),
                    "attempts": int(r.get("attempts", 0))} for r in combos],
    }


def compute_risk_score(events, downloads, logins, abuse, commands):
    score = 0.0
    score += min(events / 50.0, 25)
    score += min(commands * 3, 20)
    score += min(downloads * 10, 25)
    score += 20 if logins > 0 else 0
    score += (abuse / 100.0) * 10
    score = int(min(round(score), 100))
    if score >= 70:
        return score, "Critical", "danger"
    if score >= 45:
        return score, "High", "warning"
    if score >= 20:
        return score, "Medium", "info"
    return score, "Low", "success"


def build_risk() -> list[dict]:
    rows = ch(f"""
        SELECT src_ip,
               count()                                            AS events,
               uniqExactIf(session, session != '')                AS sessions,
               countIf(eventid = 'cowrie.command.input')          AS commands,
               countIf(eventid = 'cowrie.session.file_download')  AS downloads,
               countIf(eventid = 'cowrie.login.success')          AS logins
        FROM events
        WHERE {base_filter()} AND src_ip != '' AND ts >= now64() - INTERVAL 7 DAY
        GROUP BY src_ip ORDER BY events DESC LIMIT 40""")

    out = []
    for r in rows:
        ip = r.get("src_ip", "-")
        events = int(r.get("events", 0))
        commands = int(r.get("commands", 0))
        downloads = int(r.get("downloads", 0))
        logins = int(r.get("logins", 0))
        sessions = int(r.get("sessions", 0))

        rep = check_ip_reputation(ip)
        asn = asn_lookup_ipapi(ip)
        abuse = rep.get("score", 0)

        score, label, color = compute_risk_score(events, downloads, logins, abuse, commands)

        out.append({
            "ip": ip,
            "risk_score": score,
            "risk_label": label,
            "risk_color": color,
            "events": events,
            "sessions": sessions,
            "commands": commands,
            "downloads": downloads,
            "logins": logins,
            "abuse_score": abuse,
            "provider": asn.get("provider", "Unknown"),
            "org": asn.get("org"),
            "asn": asn.get("asn"),
        })

    out.sort(key=lambda x: x["risk_score"], reverse=True)
    return out


def build_services() -> list[dict]:
    """Attack-surface breakdown: telemetry grouped by destination port/service.

    Reuses the connect/login events every sensor emits. Legacy Cowrie events
    (no `service` field) fall back to their protocol, and their dst_port
    defaults to the Cowrie listener (2222)."""
    rows = ch(f"""
        SELECT svc AS service, toString(prt) AS port,
               countIf(eventid = 'cowrie.session.connect') AS sessions,
               countIf(eventid = 'cowrie.login.failed')    AS failed_logins,
               countIf(eventid = 'cowrie.login.success')   AS success_logins,
               uniqExact(src_ip)                           AS sources,
               {ep("max(ts)")}                             AS last_seen,
               groupUniqArrayIf(sensor, sensor != '')      AS sensors
        FROM (
            SELECT eventid, src_ip, ts, sensor,
                   if(service != '', if(service = 'http-alt', 'http', service),
                      if(protocol != '', protocol, 'ssh')) AS svc,
                   if(dst_port != 0, dst_port, 2222) AS prt
            FROM events
            WHERE {base_filter()}
              AND eventid IN ('cowrie.session.connect', 'cowrie.login.failed', 'cowrie.login.success'))
        GROUP BY svc, prt ORDER BY sessions DESC LIMIT 50""")

    out = []
    for r in rows:
        service = r.get("service", "-") or "-"
        sensors = r.get("sensors")
        if isinstance(sensors, list):
            sensor_list = sensors
        elif sensors:
            sensor_list = [sensors]
        else:
            sensor_list = []
        # Sanitize sensor names before they leave the API: Cowrie reports the
        # EC2 hostname (ip-172-31-x-x) which leaks internal addressing.
        sensor_list = [
            s if str(s).lower().startswith("porttrap") else "cowrie"
            for s in sensor_list
        ]
        sensor_list = list(dict.fromkeys(sensor_list))   # dedupe, keep order
        # Cowrie binds 2222 but port 22 is the exposed one (22 -> 2222 forward),
        # so label SSH with its internet-facing port.
        port = r.get("port", "-")
        if service == "ssh" and port in ("2222", "-", None):
            port = "22"
        out.append({
            "service": service,
            "port": port,
            "sessions": int(r.get("sessions", 0) or 0),
            "sources": int(r.get("sources", 0) or 0),
            "failed_logins": int(r.get("failed_logins", 0) or 0),
            "success_logins": int(r.get("success_logins", 0) or 0),
            "last_seen": fmt_time(r.get("last_seen")),
            "sensors": sensor_list,
        })

    out.sort(key=lambda x: x["sessions"], reverse=True)
    return out


def build_trends() -> dict:
    """Timeseries + top-country leaderboard for the Overview analytics row.

    hourly  -> attacks per hour, last 24h   (area chart)
    daily   -> attacks per day, last 7d     (area chart, wide view)
    countries -> all-time top attacker countries (Talos-style leaderboard)
    """
    bf = base_filter()

    def filled(rows, step, n):
        """Zero-fill missing buckets so the chart line doesn't skip gaps."""
        got = {int(float(r["t"])): int(r["events"]) for r in rows}
        end = int(time.time()) // step * step
        return [{"t": fmt_time(b), "count": got.get(b, 0)} for b in range(end - (n - 1) * step, end + 1, step)]

    hourly = ch(f"""SELECT toUnixTimestamp(toStartOfHour(ts)) AS t, count() AS events FROM events
                    WHERE {bf} AND ts >= now64() - INTERVAL 24 HOUR GROUP BY t ORDER BY t""")
    daily = ch(f"""SELECT toUnixTimestamp(toStartOfDay(ts)) AS t, count() AS events FROM events
                   WHERE {bf} AND ts >= toStartOfDay(now()) - INTERVAL 7 DAY GROUP BY t ORDER BY t""")

    # countries: aggregate per IP in the DB, map IP -> country here (MaxMind)
    per_ip = ch(f"""SELECT src_ip, count() AS events FROM events
                    WHERE {bf} AND src_ip != '' GROUP BY src_ip""")
    agg: dict[str, list] = {}
    for r in per_ip:
        c = geo_lookup(r["src_ip"])["Country"]
        if not c:
            continue
        a = agg.setdefault(c, [0, 0])
        a[0] += int(r["events"])
        a[1] += 1
    countries = sorted(agg.items(), key=lambda kv: kv[1][0], reverse=True)[:12]
    total_geo = sum(v[0] for _, v in countries) or 1
    country_rows = [{
        "country": c,
        "events": v[0],
        "sources": v[1],
        "pct": round(v[0] / total_geo * 100, 1),
    } for c, v in countries]

    # day-of-week x hour attack heatmap (7d window). dow: 0=Sun .. 6=Sat
    heat = ch(f"""
        SELECT toDayOfWeek(toTimeZone(ts, 'Europe/London')) % 7 AS dow,
               toHour(toTimeZone(ts, 'Europe/London'))          AS hour,
               count() AS events
        FROM events WHERE {bf} AND ts >= now64() - INTERVAL 7 DAY
        GROUP BY dow, hour""")
    heatmap = [{"dow": int(r["dow"]), "hour": int(r["hour"]), "count": int(r["events"])} for r in heat]

    return {"hourly": filled(hourly, 3600, 25), "daily": filled(daily, 86400, 8),
            "countries": country_rows, "heatmap": heatmap}


# ===========================================================================
# THREAT FEEDS — STIX 2.1 + plaintext, built from the existing caches
# (no extra query load; risk + downloads caches already hold the IOCs)
# ===========================================================================
def _warm(cache: dict, name: str):
    """Feeds read caches only. Building them inline (40 AbuseIPDB lookups,
    VirusTotal at 4 req/min) made a request after a restart hang for minutes."""
    rows = cache.get("data")
    if rows is None:
        raise HTTPException(status_code=503, detail=f"{name} feed warming up after a restart, retry in a few minutes",
                            headers={"Retry-After": "120"})
    return rows


def _feed_ips() -> list[dict]:
    rows = _warm(risk_cache, "risk")
    return [r for r in rows
            if r.get("risk_score", 0) >= FEED_MIN_RISK and feed_ip_allowed(r.get("ip"))]


def feed_ip_allowed(value) -> bool:
    """True only for a public IP that isn't in FEED_EXCLUDE_IPS / IGNORE_IPS."""
    try:
        ip = ipaddress.ip_address(str(value).strip())
    except ValueError:
        return False
    if (ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_reserved
            or ip.is_multicast or ip.is_unspecified):
        return False
    return not any(ip.version == n.version and ip in n for n in FEED_EXCLUDE_NETS)


def feed_url_allowed(url: str) -> bool:
    """Drop connectivity checks and URLs hosted on an excluded/private IP."""
    if not url or is_connectivity_check(url):
        return False
    host = url_host(url)
    try:
        ipaddress.ip_address(host)
    except ValueError:
        return True                    # a domain name, keep it
    return feed_ip_allowed(host)


def build_all_ips() -> list[dict]:
    """Every source IP seen in the last FEED_ALL_DAYS days, any activity."""
    rows = ch(f"""
        SELECT src_ip, count() AS events, toString(max(ts)) AS last_seen
        FROM events
        WHERE {base_filter()} AND src_ip != ''
          AND ts >= now64() - toIntervalDay({{days:UInt16}})
        GROUP BY src_ip ORDER BY events DESC""", days=FEED_ALL_DAYS)
    return [{"ip": r["src_ip"], "events": int(r["events"]), "last_seen": r["last_seen"]}
            for r in rows if feed_ip_allowed(r.get("src_ip"))]


def _feed_all_ips() -> list[dict]:
    return [r for r in _warm(all_ips_cache, "all-ips") if feed_ip_allowed(r.get("ip"))]


def _utc_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _feed_hashes() -> list[dict]:
    """One entry per SHA-256. The downloads cache has a row per
    (source IP, URL, file), so the same payload dropped by many attackers
    appeared many times. Rows arrive newest first, so the first one seen
    keeps the latest last_seen."""
    rows = _warm(downloads_cache, "downloads")
    out: dict[str, dict] = {}
    for r in rows:
        sha = (r.get("shasum") or "").strip().lower()
        if not sha or sha == "-":
            continue
        vt = r.get("virustotal") or {}
        mal = int(vt.get("malicious", 0) or 0) if vt.get("found") else 0
        if mal < FEED_MIN_VT_MALICIOUS:
            continue
        if sha in out:
            out[sha]["vt_malicious"] = max(out[sha]["vt_malicious"], mal)
            continue
        out[sha] = {
            "sha256": sha,
            "vt_malicious": mal,
            "label": vt.get("popular_threat_label") or vt.get("meaningful_name") or "",
            "last_seen": r.get("time", "-"),
        }
    return list(out.values())


def _stix_id(kind: str, value: str) -> str:
    """Deterministic STIX id so re-published indicators keep the same identity."""
    return f"{kind}--{uuid.uuid5(uuid.NAMESPACE_URL, f'shucayb.com/{kind}/{value}')}"


def build_stix_bundle() -> dict:
    now_iso = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.000Z")
    identity_id = _stix_id("identity", FEED_IDENTITY_NAME)
    objects = [{
        "type": "identity",
        "spec_version": "2.1",
        "id": identity_id,
        "created": now_iso,
        "modified": now_iso,
        "name": FEED_IDENTITY_NAME,
        "identity_class": "system",
        "description": "Indicators observed attacking an internet-exposed honeypot network (Cowrie SSH + porttrap multi-port sensors).",
    }]

    for r in _feed_ips():
        ip = r["ip"]
        objects.append({
            "type": "indicator",
            "spec_version": "2.1",
            "id": _stix_id("indicator", f"ip/{ip}"),
            "created": now_iso,
            "modified": now_iso,
            "created_by_ref": identity_id,
            "name": f"Honeypot attacker {ip} ({r.get('risk_label', 'High')} risk)",
            "description": f"Observed events={r.get('events', 0)} commands={r.get('commands', 0)} payloads={r.get('downloads', 0)} logins={r.get('logins', 0)} abuseipdb={r.get('abuse_score', 0)}",
            "indicator_types": ["malicious-activity"],
            "pattern": f"[ipv4-addr:value = '{ip}']",
            "pattern_type": "stix",
            "valid_from": now_iso,
            "confidence": int(r.get("risk_score", 50)),
            "labels": ["honeypot", "brute-force" if r.get("logins", 0) == 0 else "compromise"],
        })

    for h in _feed_hashes():
        sha = h["sha256"]
        objects.append({
            "type": "indicator",
            "spec_version": "2.1",
            "id": _stix_id("indicator", f"sha256/{sha}"),
            "created": now_iso,
            "modified": now_iso,
            "created_by_ref": identity_id,
            "name": f"Captured payload {sha[:16]}…" + (f" ({h['label']})" if h.get("label") else ""),
            "description": f"Payload dropped on honeypot; VirusTotal malicious={h['vt_malicious']}",
            "indicator_types": ["malicious-activity"],
            "pattern": f"[file:hashes.'SHA-256' = '{sha}']",
            "pattern_type": "stix",
            "valid_from": now_iso,
            "confidence": min(95, 40 + h["vt_malicious"] * 2),
            "labels": ["honeypot", "malware"],
        })

    return {
        "type": "bundle",
        "id": f"bundle--{uuid.uuid4()}",
        "objects": objects,
    }


# ===========================================================================
# DISCORD ALERTING (v7.7.0)
#   Posts new alerts from alerts_cache to Discord via webhook.
#   - Dedupe: posted_alerts table in notes.db, key = sha256(alert|src_ip).
#     A rule+IP pair re-posts only after DISCORD_REALERT_SEC (default 24h),
#     so growing evidence counts don't re-trigger.
#   - Flood control: ONE webhook call per cycle, max DISCORD_MAX_EMBEDS
#     individual embeds; the rest collapse into a "+N more alerts" summary.
#     At 60s/cycle that is <=1 msg/min — far under Discord's webhook limits.
#   - Severity colors match the dashboard palette (red/amber/grey).
# ===========================================================================
DISCORD_SEV_COLOR = {"Critical": 0xFF5A5F, "High": 0xF0A030, "Medium": 0x9AA3B2, "Low": 0x6A7188}
DISCORD_SEV_RANK = {"Critical": 4, "High": 3, "Medium": 2, "Low": 1}


def discord_db_init():
    con = sqlite3.connect(NOTES_DB_PATH)
    cur = con.cursor()
    cur.execute("""
        CREATE TABLE IF NOT EXISTS posted_alerts (
            key TEXT PRIMARY KEY,
            alert TEXT,
            ip TEXT,
            severity TEXT,
            first_posted_ts REAL,
            last_posted_ts REAL,
            times_posted INTEGER DEFAULT 1
        )
    """)
    con.commit()
    con.close()


def _alert_key(a: dict) -> str:
    return hashlib.sha256(f'{a.get("alert", "-")}|{a.get("ip", "-")}'.encode()).hexdigest()


def _pivots(ip: str) -> str:
    return (f"[AbuseIPDB](https://www.abuseipdb.com/check/{ip}) · "
            f"[VirusTotal](https://www.virustotal.com/gui/ip-address/{ip}) · "
            f"[Shodan](https://www.shodan.io/host/{ip}) · "
            f"[Censys](https://search.censys.io/hosts/{ip})")


def _evidence_str(a: dict) -> str:
    ev = a.get("evidence") or {}
    parts = [f"{k}={v}" for k, v in ev.items() if v not in (None, "")]
    return " · ".join(parts) or "—"


def _alert_embed(a: dict) -> dict:
    ip = a.get("ip", "-")
    return {
        "title": f'{a.get("severity", "-")} — {a.get("alert", "-")}',
        "url": DASHBOARD_URL,
        "color": DISCORD_SEV_COLOR.get(a.get("severity"), 0x6A7188),
        "description": f"`{ip}`\n{_pivots(ip)}",
        "fields": [
            {"name": "Evidence", "value": _evidence_str(a), "inline": True},
            {"name": "Time", "value": str(a.get("time", "-")), "inline": True},
        ],
        "footer": {"text": "Honeypot SOC"},
    }


def _collapse_embed(rest: list[dict]) -> dict:
    sev_counts: dict[str, int] = {}
    ip_counts: dict[str, int] = {}
    for a in rest:
        sev_counts[a.get("severity", "-")] = sev_counts.get(a.get("severity", "-"), 0) + 1
        ip_counts[a.get("ip", "-")] = ip_counts.get(a.get("ip", "-"), 0) + 1
    sev_line = " · ".join(
        f"{s} {n}" for s, n in sorted(sev_counts.items(), key=lambda kv: -DISCORD_SEV_RANK.get(kv[0], 0))
    )
    top = sorted(ip_counts.items(), key=lambda kv: -kv[1])[:5]
    ip_line = ", ".join(f"`{ip}` ({n})" if n > 1 else f"`{ip}`" for ip, n in top)
    return {
        "title": f"+{len(rest)} more alerts",
        "url": DASHBOARD_URL,
        "color": 0x6A7188,
        "description": f"{sev_line}\nTop sources: {ip_line}",
        "footer": {"text": "Honeypot SOC"},
    }


def _discord_new_alerts(results: list[dict], now: float) -> list[dict]:
    """Alerts at/above min severity whose rule+IP wasn't posted in the last
    DISCORD_REALERT_SEC. Also dedupes within the batch itself."""
    min_rank = DISCORD_SEV_RANK.get(DISCORD_MIN_SEVERITY, 2)
    cand = [a for a in results if DISCORD_SEV_RANK.get(a.get("severity"), 0) >= min_rank]
    if not cand:
        return []
    con = sqlite3.connect(NOTES_DB_PATH)
    cur = con.cursor()
    fresh, seen = [], set()
    for a in cand:
        k = _alert_key(a)
        if k in seen:
            continue
        row = cur.execute("SELECT last_posted_ts FROM posted_alerts WHERE key=?", (k,)).fetchone()
        if row is not None and (now - row[0]) < DISCORD_REALERT_SEC:
            continue
        seen.add(k)
        fresh.append(a)
    con.close()
    return fresh


def _discord_record(alerts: list[dict], now: float):
    if not alerts:
        return
    con = sqlite3.connect(NOTES_DB_PATH)
    cur = con.cursor()
    for a in alerts:
        cur.execute(
            """
            INSERT INTO posted_alerts (key, alert, ip, severity, first_posted_ts, last_posted_ts, times_posted)
            VALUES (?, ?, ?, ?, ?, ?, 1)
            ON CONFLICT(key) DO UPDATE SET
                last_posted_ts = excluded.last_posted_ts,
                severity = excluded.severity,
                times_posted = times_posted + 1
            """,
            (_alert_key(a), a.get("alert", "-"), a.get("ip", "-"), a.get("severity", "-"), now, now),
        )
    con.commit()
    con.close()


def _discord_post(embeds: list[dict]) -> bool:
    payload = {"username": "SOC Alerts", "embeds": embeds[:10]}
    for attempt in (1, 2):
        try:
            r = requests.post(DISCORD_WEBHOOK_URL, json=payload, timeout=10)
            if r.status_code in (200, 204):
                return True
            if r.status_code == 429 and attempt == 1:
                try:
                    delay = float(r.json().get("retry_after", 2.0))
                except Exception:
                    delay = 2.0
                time.sleep(min(delay, 10.0))
                continue
            print(f"[discord] webhook error {r.status_code}: {r.text[:200]}")
            return False
        except Exception as e:
            print(f"[discord] post failed: {e}")
            return False
    return False


def _discord_alerter_loop():
    time.sleep(90)  # alerts thread starts at 50s; give its first pass time
    print("[discord] alerter running")
    while True:
        try:
            data = alerts_cache.get("data") or {}
            results = data.get("results") or []
            now = now_epoch()
            fresh = _discord_new_alerts(results, now)
            if fresh:
                fresh.sort(key=lambda a: DISCORD_SEV_RANK.get(a.get("severity"), 0), reverse=True)
                head, rest = fresh[:DISCORD_MAX_EMBEDS], fresh[DISCORD_MAX_EMBEDS:]
                embeds = [_alert_embed(a) for a in head]
                if rest:
                    embeds.append(_collapse_embed(rest))
                if _discord_post(embeds):
                    _discord_record(fresh, now)
                    print(f"[discord] posted {len(head)} alerts"
                          + (f" (+{len(rest)} collapsed)" if rest else ""))
        except Exception as e:
            print(f"[discord] loop error: {e}")
        time.sleep(DISCORD_POLL_SEC)


discord_db_init()


# ===========================================================================
# STAGGERED BACKGROUND REFRESH THREADS
#   geo(0) dashboard(25) alerts(50) feed(75) commands(100) creds(125) risk(150) downloads(175)
# ===========================================================================
def _loop(fn, cache, label, first_delay, ttl):
    time.sleep(first_delay)
    while True:
        try:
            cache["data"] = fn()
            cache["ts"] = now_epoch()
            print(f"[cache] {label} refreshed")
        except Exception as e:
            print(f"[cache] {label} error: {e}")
        time.sleep(ttl)


def _refresh_alerts_loop():
    time.sleep(50)
    while True:
        try:
            window = "24h"
            alerts_cache["data"] = {"window": window, "results": build_alerts(window)}
            alerts_cache["ts"] = now_epoch()
            alerts_cache["window"] = window
            print("[cache] alerts refreshed")
        except Exception as e:
            print(f"[cache] alerts error: {e}")
        time.sleep(CACHE_TTL_ALERTS)


@app.on_event("startup")
def start_cache_threads():
    threading.Thread(target=_loop, args=(build_geo, geo_cache, "geo", 0, CACHE_TTL_GEO), daemon=True).start()
    threading.Thread(target=_loop, args=(build_dashboard, dashboard_cache, "dashboard", 25, CACHE_TTL_DASHBOARD), daemon=True).start()
    threading.Thread(target=_refresh_alerts_loop, daemon=True).start()
    threading.Thread(target=_loop, args=(build_livefeed, livefeed_cache, "livefeed", 75, CACHE_TTL_LIVEFEED), daemon=True).start()
    threading.Thread(target=_loop, args=(build_commands, commands_cache, "commands", 100, CACHE_TTL_COMMANDS), daemon=True).start()
    threading.Thread(target=_loop, args=(build_creds, creds_cache, "creds", 125, CACHE_TTL_CREDS), daemon=True).start()
    threading.Thread(target=_loop, args=(build_risk, risk_cache, "risk", 150, CACHE_TTL_RISK), daemon=True).start()
    threading.Thread(target=_loop, args=(build_downloads, downloads_cache, "downloads", 175, CACHE_TTL_DOWNLOADS), daemon=True).start()
    threading.Thread(target=_loop, args=(build_services, services_cache, "services", 200, CACHE_TTL_SERVICES), daemon=True).start()
    threading.Thread(target=_loop, args=(build_harvest, harvest_cache, "harvest", 45, CACHE_TTL_HARVEST), daemon=True).start()
    threading.Thread(target=_loop, args=(build_trends, trends_cache, "trends", 225, CACHE_TTL_TRENDS), daemon=True).start()
    threading.Thread(target=_loop, args=(build_all_ips, all_ips_cache, "all-ips", 60, CACHE_TTL_ALL_IPS), daemon=True).start()
    print("[startup] 11 staggered cache threads launched")
    if ENABLE_DISCORD_ALERTS and DISCORD_WEBHOOK_URL:
        threading.Thread(target=_discord_alerter_loop, daemon=True).start()
        print("[startup] discord alerter launched")
    elif ENABLE_DISCORD_ALERTS:
        print("[startup] discord alerter SKIPPED — DISCORD_WEBHOOK_URL is empty")


# ===========================================================================
# IP PROFILE (on-demand, with incident timeline)
# ===========================================================================
def ip_profile(ip: str, window: str) -> dict:
    bf = f"{base_filter()} AND {window_sql(window)} AND src_ip = {{ip:String}}"
    noisy = sql_noisy()

    s = ch(f"""
        SELECT count() AS events,
               uniqExactIf(session, session != '')               AS sessions,
               {ep("min(ts)")}                                   AS first_seen,
               {ep("max(ts)")}                                   AS last_seen,
               countIf(eventid = 'cowrie.command.input')         AS commands,
               countIf(eventid = 'cowrie.session.file_download') AS downloads,
               countIf(eventid = 'cowrie.login.success')         AS logins
        FROM events WHERE {bf}""", ip=ip)[0]

    breakdown = ch(f"""SELECT eventid, count() AS count FROM events
                       WHERE {bf} AND eventid NOT IN {{noisy:Array(String)}}
                       GROUP BY eventid ORDER BY count DESC LIMIT 10""", ip=ip, noisy=noisy)
    creds = ch(f"""SELECT username, password, count() AS attempts FROM events
                   WHERE {bf} AND eventid IN ('cowrie.login.failed', 'cowrie.login.success')
                   GROUP BY username, password ORDER BY attempts DESC LIMIT 20""", ip=ip)
    commands = ch(f"""SELECT input, count() AS hits FROM events
                      WHERE {bf} AND eventid = 'cowrie.command.input'
                      GROUP BY input ORDER BY hits DESC LIMIT 50""", ip=ip)
    # latest 100 events, shown oldest-first (a busy attacker has thousands)
    timeline = ch(f"""
        SELECT _time, eventid, session, detail FROM (
            SELECT ts, {ep("ts")} AS _time, eventid, session,
                   multiIf(input != '', input, url != '', url, username != '', username, '-') AS detail
            FROM events WHERE {bf} AND eventid NOT IN {{noisy:Array(String)}}
            ORDER BY ts DESC LIMIT 100)
        ORDER BY ts ASC""", ip=ip, noisy=noisy)
    downloads = ch(f"""SELECT {ep("ts")} AS _time, url, outfile, shasum FROM events
                       WHERE {bf} AND eventid = 'cowrie.session.file_download'
                       ORDER BY ts DESC LIMIT 50""", ip=ip)

    enrichment = enrich_ip(ip)
    events = int(s.get("events", 0) or 0)
    commands_n = int(s.get("commands", 0) or 0)
    downloads_n = int(s.get("downloads", 0) or 0)
    logins_n = int(s.get("logins", 0) or 0)
    abuse = enrichment["reputation"].get("score", 0)
    score, label, color = compute_risk_score(events, downloads_n, logins_n, abuse, commands_n)

    s["events"] = events
    s["sessions"] = int(s.get("sessions", 0) or 0)
    s["commands"] = commands_n
    s["downloads"] = downloads_n
    s["logins"] = logins_n
    s["first_seen"] = fmt_time(s.get("first_seen")) if events else "-"
    s["last_seen"] = fmt_time(s.get("last_seen")) if events else "-"

    normalized_downloads = []
    for d in downloads:
        shasum = d.get("shasum") or "-"
        normalized_downloads.append({
            "time": fmt_time(d.get("_time")),
            "url": d.get("url") or "-",
            "outfile": d.get("outfile") or "-",
            "shasum": shasum,
            "virustotal": virustotal_lookup_hash(shasum) if shasum and shasum != "-" else None,
        })

    normalized_timeline = []
    for trow in timeline:
        eid = trow.get("eventid") or "-"
        normalized_timeline.append({
            "time": fmt_time(trow.get("_time")),
            "event": event_label(eid),
            "eventid": eid,
            "detail": trow.get("detail", "-"),
            "session": trow.get("session") or "-",
        })

    return {
        "ip": ip,
        "window": window,
        "risk": {"score": score, "label": label, "color": color},
        "enrichment": enrichment,
        "stats": s,
        "event_breakdown": breakdown,
        "top_creds": creds,
        "top_commands": commands,
        "timeline": normalized_timeline,
        "downloads": normalized_downloads,
        "notes": notes_db_list(ip=ip, limit=50),
    }


# ===========================================================================
# MODELS
# ===========================================================================
class NoteIn(BaseModel):
    ip: Optional[str] = None
    session: Optional[str] = None
    author: Optional[str] = None
    note: str


# ===========================================================================
# ENDPOINTS
# ===========================================================================
@app.get("/health")
def health():
    try:
        info = ch("SELECT version() AS version, (SELECT count() FROM events) AS events")[0]
        return {"ok": True, "info": {"backend": "clickhouse", **info}}
    except Exception as e:
        raise HTTPException(503, f"event store unavailable: {e}")


@app.get("/dashboard")
def dashboard():
    data = dashboard_cache.get("data")
    if not data:
        data = build_dashboard()
        dashboard_cache["data"] = data
        dashboard_cache["ts"] = now_epoch()
    out = dict(data)
    out["geo_attacks"] = geo_cache.get("data") or []
    return out


@app.get("/geo")
def geo():
    if geo_cache["data"]:
        return {"window": "all", "results": geo_cache["data"]}
    rows = build_geo()
    geo_cache["data"] = rows
    geo_cache["ts"] = now_epoch()
    return {"window": "all", "results": rows}


@app.get("/alerts")
def alerts(window: str = Query("24h", pattern=r"^\d+(h|d)$")):
    if window == alerts_cache.get("window") and alerts_cache["data"]:
        return alerts_cache["data"]
    return {"window": window, "results": build_alerts(window)}


@app.get("/live-feed")
def live_feed(offset: int = Query(0, ge=0), limit: int = Query(25, ge=1, le=LIVEFEED_MAX_LIMIT)):
    rows = livefeed_cache.get("data") or []
    return {"results": rows[offset:offset + limit], "offset": offset, "limit": limit}


@app.get("/downloads")
def downloads():
    if downloads_cache["data"] is not None:
        return {"results": downloads_cache["data"]}
    rows = build_downloads()
    downloads_cache["data"] = rows
    downloads_cache["ts"] = now_epoch()
    return {"results": rows}


@app.get("/commands")
def commands():
    if commands_cache["data"] is not None:
        return commands_cache["data"]
    data = build_commands()
    commands_cache["data"] = data
    commands_cache["ts"] = now_epoch()
    return data


@app.get("/credentials")
def credentials():
    if creds_cache["data"] is not None:
        return creds_cache["data"]
    data = build_creds()
    creds_cache["data"] = data
    creds_cache["ts"] = now_epoch()
    return data


@app.get("/risk")
def risk():
    if risk_cache["data"] is not None:
        return {"results": risk_cache["data"]}
    data = build_risk()
    risk_cache["data"] = data
    risk_cache["ts"] = now_epoch()
    return {"results": data}


@app.get("/services")
def services():
    if services_cache["data"] is not None:
        return {"results": services_cache["data"]}
    data = build_services()
    services_cache["data"] = data
    services_cache["ts"] = now_epoch()
    return {"results": data}


@app.get("/trends")
def trends():
    if trends_cache["data"] is not None:
        return trends_cache["data"]
    data = build_trends()
    trends_cache["data"] = data
    trends_cache["ts"] = now_epoch()
    return data


# ---------------------------------------------------------------------------
# THREAT FEED ENDPOINTS
# ---------------------------------------------------------------------------
@app.get("/feeds/stix")
def feeds_stix():
    """STIX 2.1 bundle of high-risk attacker IPs + malicious payload hashes."""
    return build_stix_bundle()


@app.get("/feeds/ips.txt")
def feeds_ips_txt():
    rows = _feed_ips()
    lines = [
        "# shucayb.com honeypot network — high-risk attacker IPs",
        f"# generated: {_utc_iso()}",
        f"# threshold: risk_score >= {FEED_MIN_RISK} (window 7d)",
        f"# count: {len(rows)}",
    ] + [r["ip"] for r in rows]
    return Response(content="\n".join(lines) + "\n", media_type="text/plain")


@app.get("/feeds/ips_all.txt")
def feeds_ips_all_txt():
    """Every attacker IP seen, no risk threshold. Bigger, noisier blocklist."""
    rows = _feed_all_ips()
    lines = [
        "# shucayb.com honeypot network — ALL attacker IPs seen (no risk threshold)",
        f"# generated: {_utc_iso()}",
        f"# window: last {FEED_ALL_DAYS} days, any connection to a honeypot port",
        "# note: includes research scanners; prefer rate-limit/alert over hard block",
        f"# count: {len(rows)}",
    ] + [r["ip"] for r in rows]
    return Response(content="\n".join(lines) + "\n", media_type="text/plain")


@app.get("/feeds/hashes.txt")
def feeds_hashes_txt():
    rows = _feed_hashes()
    lines = [
        "# shucayb.com honeypot network — captured payload SHA-256 hashes",
        f"# generated: {_utc_iso()}",
        f"# threshold: virustotal malicious >= {FEED_MIN_VT_MALICIOUS}",
        f"# count: {len(rows)}",
    ] + [r["sha256"] for r in rows]
    return Response(content="\n".join(lines) + "\n", media_type="text/plain")


@app.get("/feeds/urls.txt")
def feeds_urls_txt():
    """Malware download URLs harvested from attacker commands (never fetched
    by the honeypot backend itself — see URL harvester)."""
    rows = harvest_cache.get("data")
    if rows is None:
        rows = captured_url_list()     # local SQLite read, cheap — safe inline
    # connectivity-check domains (wikipedia, ipify, …) are NOT malware — never
    # publish them as IOCs, or consumers end up blocking legitimate sites.
    urls = [r["url"] for r in rows if feed_url_allowed(r.get("url"))]
    lines = [
        "# shucayb.com honeypot network — malware download URLs (from attacker commands)",
        f"# generated: {_utc_iso()}",
        "# WARNING: these URLs point at live malware. Do not fetch outside a sandbox.",
        f"# count: {len(urls)}",
    ] + urls
    return Response(content="\n".join(lines) + "\n", media_type="text/plain")


@app.get("/feeds/metadata")
def feeds_metadata():
    """Answers instantly from caches; a feed whose cache is still warming after
    a restart shows count null and status "warming"."""
    def count(fn):
        try:
            return len(fn())
        except HTTPException:
            return None

    def age(c):
        return int(now_epoch() - c["ts"]) if c["ts"] else None

    n_ips = count(_feed_ips)
    n_all = count(_feed_all_ips)
    n_hashes = count(_feed_hashes)
    n_urls = len([r for r in (harvest_cache.get("data") or captured_url_list())
                  if feed_url_allowed(r.get("url"))])
    warming = None in (n_ips, n_all, n_hashes)
    return {
        "generated": _utc_iso(),
        "status": "warming" if warming else "ok",
        "publisher": FEED_IDENTITY_NAME,
        "feeds": {
            "stix": {"path": "/feeds/stix", "format": "STIX 2.1 bundle",
                     "indicators": None if None in (n_ips, n_hashes) else n_ips + n_hashes},
            "ips": {"path": "/feeds/ips.txt", "format": "newline-delimited IPv4", "count": n_ips, "min_risk_score": FEED_MIN_RISK},
            "ips_all": {"path": "/feeds/ips_all.txt", "format": "newline-delimited IPv4", "count": n_all, "window_days": FEED_ALL_DAYS},
            "hashes": {"path": "/feeds/hashes.txt", "format": "newline-delimited SHA-256", "count": n_hashes, "min_vt_malicious": FEED_MIN_VT_MALICIOUS},
            "urls": {"path": "/feeds/urls.txt", "format": "newline-delimited URL", "count": n_urls},
        },
        "source": "Cowrie SSH honeypot + porttrap multi-port sensor",
        "risk_cache_age_sec": age(risk_cache),
        "all_ips_cache_age_sec": age(all_ips_cache),
        "downloads_cache_age_sec": age(downloads_cache),
        "urls_cache_age_sec": age(harvest_cache),
    }


@app.get("/ip/{ip}/summary")
def ip_summary(ip: str, window: str = Query("7d", pattern=r"^\d+(h|d)$")):
    return ip_profile(ip, window)


@app.get("/virustotal/hash/{file_hash}")
def vt_hash_lookup(file_hash: str):
    return virustotal_lookup_hash(file_hash)


@app.get("/iocs/export")
def iocs_export(
    window: str = Query("7d", pattern=r"^\d+(h|d)$"),
    format: str = Query("json", pattern=r"^(json|csv)$"),
):
    bf = f"{base_filter()} AND {window_sql(window)}"
    top_ips = ch(f"""SELECT src_ip, count() AS events FROM events
                     WHERE {bf} AND src_ip != '' GROUP BY src_ip
                     ORDER BY events DESC LIMIT {{lim:UInt32}}""", lim=IOCS_MAX)
    downloads = ch(f"""SELECT {ep("ts")} AS _time, src_ip, url, outfile, shasum FROM events
                       WHERE {bf} AND eventid = 'cowrie.session.file_download'
                       ORDER BY ts DESC LIMIT 200""")
    for d in downloads:
        for f in ("src_ip", "url", "outfile", "shasum"):
            d[f] = d.get(f) or "-"

    enriched_ips = []
    for row in top_ips[:200]:
        ip = row.get("src_ip")
        enr = enrich_ip(ip) if ip else enrich_ip("")
        enriched_ips.append({"ip": ip, "events": int(row.get("events", 0)), "enrichment": enr})

    normalized_downloads = []
    for d in downloads:
        normalized_downloads.append({
            "time": fmt_time(d.get("_time")),
            "src_ip": d.get("src_ip", "-"),
            "url": d.get("url", "-"),
            "outfile": d.get("outfile", "-"),
            "shasum": d.get("shasum", "-"),
        })

    payload = {"window": window, "ips": enriched_ips, "downloads": normalized_downloads}
    if format == "json":
        return payload

    output = io.StringIO()
    writer = csv.writer(output)
    writer.writerow(["IOC_TYPE", "VALUE", "DETAILS"])
    for row in enriched_ips:
        rep = row["enrichment"]["reputation"]
        asn = row["enrichment"]["asn"]
        writer.writerow([
            "ip", row["ip"],
            f'events={row["events"]} abuse={rep["label"]}:{rep["score"]} asn={asn.get("asn")} provider={asn.get("provider")}',
        ])
    for d in normalized_downloads:
        val = d.get("shasum") or d.get("url") or "-"
        writer.writerow(["download", val, f'ip={d.get("src_ip","-")} url={d.get("url","-")}'])

    return Response(
        content=output.getvalue().encode("utf-8"),
        media_type="text/csv",
        headers={"Content-Disposition": f'attachment; filename="iocs_{window}.csv"'},
    )


@app.get("/notes")
def notes(ip: Optional[str] = None, session: Optional[str] = None, limit: int = Query(50, ge=1, le=200)):
    return {"results": notes_db_list(ip=ip, session=session, limit=limit)}


@app.post("/notes")
def add_note(note_in: NoteIn):
    if not note_in.note or not note_in.note.strip():
        raise HTTPException(400, "note cannot be empty")
    notes_db_add(note_in.ip, note_in.session, note_in.author, note_in.note.strip())
    return {"ok": True}
