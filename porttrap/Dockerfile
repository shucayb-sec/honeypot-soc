FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1

# Non-root. Low ports (21, 23, 25) are bound via the per-container sysctl
# net.ipv4.ip_unprivileged_port_start=0 in docker-compose.yml — no capabilities needed.
RUN useradd --system --uid 10001 --home /app porttrap \
 && mkdir -p /var/log/porttrap && chown porttrap:porttrap /var/log/porttrap

WORKDIR /app
COPY sensor.py .

USER porttrap
ENV SENSOR_LOG=/var/log/porttrap/porttrap.json \
    SENSOR_NAME=porttrap-1 \
    ENABLE_HARVESTER=0

# No HEALTHCHECK on purpose: probing a honeypot port would log a fake
# "attack" every minute. scripts/healthwatch.sh checks log freshness instead.

CMD ["python", "sensor.py"]
