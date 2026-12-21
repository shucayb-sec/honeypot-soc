-- Honeypot SOC v2 — ClickHouse schema.
-- Runs automatically on the FIRST start of the clickhouse container.
--
-- Design: inserts carry only the raw JSON line (+ which sensor it came from).
-- Every field the dashboard needs is a MATERIALIZED column, extracted by
-- ClickHouse at insert time. So Vector (live) and the history import share
-- one definition of "what a field is", and `raw` keeps the full original event.

CREATE DATABASE IF NOT EXISTS honeypot;

CREATE TABLE IF NOT EXISTS honeypot.events
(
    raw       String CODEC(ZSTD(3)),
    source    LowCardinality(String) DEFAULT '',

    ts        DateTime64(3, 'UTC') MATERIALIZED
                  parseDateTime64BestEffortOrZero(JSONExtractString(raw, 'timestamp'), 3, 'UTC'),
    eventid   LowCardinality(String) MATERIALIZED JSONExtractString(raw, 'eventid'),
    src_ip    String                 MATERIALIZED JSONExtractString(raw, 'src_ip'),
    session   String                 MATERIALIZED JSONExtractString(raw, 'session'),
    sensor    LowCardinality(String) MATERIALIZED JSONExtractString(raw, 'sensor'),
    service   LowCardinality(String) MATERIALIZED JSONExtractString(raw, 'service'),
    protocol  LowCardinality(String) MATERIALIZED JSONExtractString(raw, 'protocol'),
    dst_port  UInt16                 MATERIALIZED toUInt16(if(JSONType(raw, 'dst_port') = 'String',
                                         toUInt64OrZero(JSONExtractString(raw, 'dst_port')),
                                         JSONExtractUInt(raw, 'dst_port'))),
    username  String                 MATERIALIZED JSONExtractString(raw, 'username'),
    password  String                 MATERIALIZED JSONExtractString(raw, 'password'),
    input     String                 MATERIALIZED JSONExtractString(raw, 'input'),
    url       String                 MATERIALIZED JSONExtractString(raw, 'url'),
    outfile   String                 MATERIALIZED JSONExtractString(raw, 'outfile'),
    shasum    String                 MATERIALIZED JSONExtractString(raw, 'shasum'),

    INDEX idx_src_ip src_ip TYPE bloom_filter GRANULARITY 4   -- fast IP drill-downs
)
ENGINE = MergeTree
PARTITION BY toYYYYMM(ts)
ORDER BY (ts, eventid);
