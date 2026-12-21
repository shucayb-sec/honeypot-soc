"""One-off: load the v1 Splunk export (honeypot-YYYY-MM.json.gz) into ClickHouse.

Run inside the api container (it has `requests` and can reach ClickHouse):
    docker compose run --rm -v /opt/soc/scripts:/scripts:ro -v /root/restore:/restore:ro \
        api python /scripts/import_history.py /restore/export

What it keeps / drops (same rules as Vector applies to live data):
  - only JSON event lines — the ~11.9M lines of Cowrie's text debug log that
    v1 indexed by mistake are skipped (they don't start with "{")
  - the 7 chatter event types the dashboard never uses are dropped
Refuses to run if the table already has rows (so it can't double-import).
"""
import gzip
import json
import os
import sys
import glob

import requests

NOISE = {
    "cowrie.session.closed", "cowrie.client.version", "cowrie.client.kex",
    "cowrie.session.params", "cowrie.log.closed", "cowrie.client.var", "cowrie.client.size",
}
URL = os.environ.get("CLICKHOUSE_URL", "http://clickhouse:8123")
AUTH = (os.environ.get("CLICKHOUSE_USER", "soc"), os.environ.get("CLICKHOUSE_PASSWORD", ""))
BATCH = 50_000


def query(sql: str) -> str:
    r = requests.post(URL, params={"database": "honeypot"}, data=sql.encode(), auth=AUTH, timeout=60)
    r.raise_for_status()
    return r.text.strip()


def insert(rows: list[str]) -> None:
    r = requests.post(
        URL,
        params={"database": "honeypot", "query": "INSERT INTO events (raw, source) FORMAT JSONEachRow"},
        data="\n".join(rows).encode(),
        auth=AUTH,
        timeout=300,
    )
    if r.status_code != 200:
        raise RuntimeError(f"insert failed {r.status_code}: {r.text[:300]}")


def main(folder: str, force: bool = False) -> None:
    files = sorted(glob.glob(os.path.join(folder, "honeypot-*.json.gz")))
    if not files:
        sys.exit(f"no honeypot-*.json.gz files in {folder}")
    existing = int(query("SELECT count() FROM events"))
    if existing and not force:
        sys.exit(f"events table already has {existing:,} rows — refusing to import twice (use --force)")

    stats = {"lines": 0, "text_skipped": 0, "bad_json": 0, "noise_dropped": 0, "imported": 0}
    batch: list[str] = []
    for path in files:
        before = stats["imported"]
        with gzip.open(path, "rt", encoding="utf-8", errors="replace") as fh:
            for line in fh:
                stats["lines"] += 1
                line = line.strip()
                if not line.startswith("{"):
                    stats["text_skipped"] += 1
                    continue
                try:
                    ev = json.loads(line)
                except ValueError:
                    stats["bad_json"] += 1
                    continue
                if ev.get("eventid") in NOISE:
                    stats["noise_dropped"] += 1
                    continue
                src = "porttrap" if str(ev.get("sensor", "")).startswith(("porttrap", "harvester")) else "cowrie"
                batch.append(json.dumps({"raw": line, "source": src}))
                stats["imported"] += 1
                if len(batch) >= BATCH:
                    insert(batch)
                    batch = []
        print(f"  {os.path.basename(path)}: +{stats['imported'] - before:,}", flush=True)
    if batch:
        insert(batch)

    print("\n" + "\n".join(f"{k:>14}: {v:,}" for k, v in stats.items()))
    print(f"{'in ClickHouse':>14}: {int(query('SELECT count() FROM events')):,}")


if __name__ == "__main__":
    if len(sys.argv) < 2:
        sys.exit(__doc__)
    main(sys.argv[1], force="--force" in sys.argv)
