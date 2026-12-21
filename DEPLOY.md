# Deploying SOC v2 (ClickHouse) on a VPS

Reference host: Hostinger KVM 4 (4 vCPU / 16 GB), Ubuntu 26.04 LTS, UK. Server IP shown as `<SERVER_IP>`. Everything lives in `/opt/soc`.
Stack: **cowrie · porttrap → vector → clickhouse ← api ← caddy** (6 containers).

Do the steps **in order**. The history import (step 7) must run while the
events table is still empty, i.e. before Vector and the honeypots start (step 11).

---

## 1. Install Docker (official repository)

```bash
install -m 0755 -d /etc/apt/keyrings
curl -fsSL https://download.docker.com/linux/ubuntu/gpg -o /etc/apt/keyrings/docker.asc
CODENAME=$(. /etc/os-release && echo "$VERSION_CODENAME")
# If Docker has no repo for this release yet, fall back to 24.04's ("noble"):
curl -sfI "https://download.docker.com/linux/ubuntu/dists/$CODENAME/Release" >/dev/null || CODENAME=noble
echo "deb [arch=amd64 signed-by=/etc/apt/keyrings/docker.asc] https://download.docker.com/linux/ubuntu $CODENAME stable" \
  > /etc/apt/sources.list.d/docker.list
apt update && apt install -y docker-ce docker-ce-cli containerd.io docker-compose-plugin
docker --version && docker compose version
```

## 2. Move admin SSH from 22 to 3333 (Cowrie needs port 22)

Keep your current SSH window open the whole time.

```bash
echo "Port 3333" > /etc/ssh/sshd_config.d/01-port.conf
sshd -t && systemctl daemon-reload && systemctl restart ssh.socket
ss -lntp | grep -E ':(22|3333)\b'
```
Provider firewall: **add TCP 3333 from your home IP only**, sync. (Docker publishes ports past ufw, so use the provider's upstream firewall.)
From the Mac, in a NEW terminal — must work before you continue:
`ssh -p 3333 -i "<your key>" root@<SERVER_IP>`

## 3. Copy the project and the export to the server (from the Mac)

`/opt/soc` must NOT exist yet (otherwise scp nests the folder).

```bash
KEY="$HOME/.ssh/<your-key>.pem"
scp -P 3333 -i "$KEY" -r ./honeypot-soc root@<SERVER_IP>:/opt/soc
ssh -p 3333 -i "$KEY" root@<SERVER_IP> 'mkdir -p /root/restore/export'
scp -P 3333 -i "$KEY" ~/Backups/soc-export/honeypot-*.json.gz root@<SERVER_IP>:/root/restore/export/
scp -P 3333 -i "$KEY" ~/Backups/soc-export/soc-api-export.tgz root@<SERVER_IP>:/root/restore/
```

## 4. Secrets

```bash
cd /opt/soc
cp .env.example .env && chmod 600 .env
openssl rand -base64 24 | tr -d '/+='     # use as CLICKHOUSE_PASSWORD
nano .env                                  # fill in every value
chmod +x scripts/*.sh
```

## 5. GeoIP + validate + build

```bash
cd /opt/soc
scripts/geoip-update.sh
docker compose config -q && echo "compose OK"
docker compose run --rm --no-deps --entrypoint vector vector validate --no-environment /etc/vector/vector.yaml
docker compose build
docker compose up --no-start               # creates networks + empty volumes
```
Both checks must pass. If Vector's validate complains, paste the error before going further.

## 6. Start ClickHouse

```bash
docker compose up -d clickhouse
docker compose ps clickhouse               # wait for "healthy" (~30 s)
set -a; . ./.env; set +a
docker compose exec clickhouse clickhouse-client --user "$CLICKHOUSE_USER" --password "$CLICKHOUSE_PASSWORD" \
  -q "SHOW TABLES FROM honeypot"           # -> events
```

## 7. Import the history (events table must still be empty)

```bash
cd /opt/soc
docker compose run --rm -v /opt/soc/scripts:/scripts:ro -v /root/restore:/restore:ro \
  api python /scripts/import_history.py /restore/export
```
Takes a few minutes. Expected result: **~6,279,000 imported**: the 7,434,470
JSON events from v1, minus 1,155,251 chatter events dropped (the same rule Vector
applies live). The ~11.9M text-log lines are skipped. Paste the summary if it's far off.

## 8. Restore notes.db (analyst notes, harvested URLs, alert history)

```bash
cd /root/restore && tar -xzf soc-api-export.tgz honeypot-api/notes.db
docker run --rm -v soc_api-data:/d -v /root/restore:/r alpine sh -c \
  "cp /r/honeypot-api/notes.db /d/notes.db && chown 10002:10002 /d/notes.db"
```

## 9. DNS + web ports

- DNS: `soc.shucayb.com` and `api.shucayb.com` → **A record <SERVER_IP>**
  (remove the old CloudFront / EC2 records).
- Hostinger firewall: **TCP 80 and 443 from anywhere**, sync.

## 10. Start the API and the website

```bash
cd /opt/soc && docker compose up -d api caddy
docker compose logs -f caddy               # watch it get TLS certificates, Ctrl-C to exit
curl -s https://api.shucayb.com/health; echo
```
`/health` should show `"backend":"clickhouse"` and the event count.

## 11. Go live: Vector + honeypots

Hostinger firewall — open to **anywhere**, then sync:
TCP **22, 21, 23, 25, 2375, 3306, 5432, 5900, 6379, 8080, 9200, 27017**
(22 now goes to Cowrie; your admin SSH is 3333 from your home IP only.)

```bash
cd /opt/soc && docker compose up -d vector cowrie porttrap
docker compose ps                          # all 6 running
```

## 12. Scheduled jobs

```bash
crontab -e
```
```
*/5 * * * * /opt/soc/scripts/healthwatch.sh >/dev/null 2>&1
30 3 * * *  /opt/soc/scripts/maintenance.sh >> /var/log/soc-maintenance.log 2>&1
0 4 * * 1   /opt/soc/scripts/geoip-update.sh >> /var/log/soc-geoip.log 2>&1
```

## 13. Verify (after ~15 minutes live)

```bash
cd /opt/soc && set -a; . ./.env; set +a
docker compose exec clickhouse clickhouse-client --user "$CLICKHOUSE_USER" --password "$CLICKHOUSE_PASSWORD" -q "
  SELECT source, eventid, count() FROM honeypot.events
  WHERE ts > now() - INTERVAL 15 MINUTE GROUP BY 1, 2 ORDER BY 3 DESC"
```
- rows from both `cowrie` and `porttrap`
- **no** `cowrie.session.closed`, `client.version`, `client.kex` (dropped by Vector)
- https://soc.shucayb.com: map shows the **UK** sensor, live feed moving

Then `rm -rf /root/restore` and tear down the old EC2 / VMs (DNS first).

---

## Querying the data yourself (replaces Splunk's search bar)

```bash
cd /opt/soc && set -a; . ./.env; set +a
docker compose exec clickhouse clickhouse-client --user "$CLICKHOUSE_USER" --password "$CLICKHOUSE_PASSWORD" -d honeypot
```
```sql
SELECT src_ip, count() AS n FROM events WHERE ts > now() - INTERVAL 1 DAY GROUP BY src_ip ORDER BY n DESC LIMIT 10;
SELECT input, count() FROM events WHERE eventid = 'cowrie.command.input' GROUP BY input ORDER BY 2 DESC LIMIT 20;
SELECT raw FROM events WHERE src_ip = '1.2.3.4' ORDER BY ts DESC LIMIT 5;   -- the full original event
```

## Monitoring

| What | How |
|---|---|
| Quick look | Hostinger panel → VPS overview (CPU, RAM, disk, bandwidth) |
| Per container | `docker stats --no-stream` |
| Disk / memory | `df -h /` · `free -h` |
| Logs | `docker compose logs --tail 50 <service>` |
| Alerts | `healthwatch.sh` → Discord: disk ≥80%, memory <10%, container down/unhealthy, no sensor events for 30 min |

## Daily config backup to GitHub (optional, one-time setup)

```bash
ssh-keygen -t ed25519 -N "" -f /root/.ssh/soc_github -C soc-vps-backup
cat /root/.ssh/soc_github.pub      # GitHub repo → Settings → Deploy keys → add, tick "Allow write access"
printf 'Host github.com\n  IdentityFile /root/.ssh/soc_github\n  IdentitiesOnly yes\n' >> /root/.ssh/config
cd /opt/soc && git init -b main && git remote add origin git@github.com:<you>/soc-v2.git
git add -A && git status        # CHECK: .env and *.mmdb must NOT be listed
git commit -m "initial v2 config" && git push -u origin main
# then add to crontab:  0 5 * * * /opt/soc/scripts/git-backup.sh >> /var/log/soc-git-backup.log 2>&1
```

## Later (hardening backlog)
- Admin SSH over Tailscale only; close 3333 in the Hostinger firewall
- ufw on the host + disable public IPv6 (`/etc/sysctl.d/99-disable-ipv6.conf`)
- `DOCKER-USER` egress rules: honeynet (172.30.10.0/24) may only reach TCP 80/443 + DNS
- Separate ClickHouse users: insert-only for Vector, read-only for the API
- Payload hasher: point it at ClickHouse, run as its own container, after 2–4 weeks without abuse reports
- Pin `COWRIE_TAG` once the stack is confirmed working
- Nightly ClickHouse backup to cloud storage (`BACKUP TABLE honeypot.events TO Disk(...)`)
