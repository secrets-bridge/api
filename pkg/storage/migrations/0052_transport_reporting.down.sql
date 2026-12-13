ALTER TABLE gateway_replicas
    DROP COLUMN transport_reported_at,
    DROP COLUMN transport_key_exchange,
    DROP COLUMN transport_tls_version;

ALTER TABLE agents
    DROP COLUMN transport_reported_at,
    DROP COLUMN transport_key_exchange,
    DROP COLUMN transport_tls_version;
