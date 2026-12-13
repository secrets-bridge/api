-- skills#125 / api#359: post-quantum TLS, phase 1. Agents and Gateway
-- replicas report the TLS version and key-exchange group of their
-- connection to the control plane. Self-reported and display only:
-- nothing authorises on these columns. Closed value sets; anything else
-- is stored as 'unknown'. Group names are the IANA TLS Supported Groups
-- names.
ALTER TABLE agents
    ADD COLUMN transport_tls_version  TEXT
        CHECK (transport_tls_version IN ('1.2', '1.3', 'unknown')),
    ADD COLUMN transport_key_exchange TEXT
        CHECK (transport_key_exchange IN ('X25519MLKEM768', 'SecP256r1MLKEM768', 'SecP384r1MLKEM1024',
                                          'x25519', 'secp256r1', 'secp384r1', 'secp521r1', 'unknown')),
    ADD COLUMN transport_reported_at  TIMESTAMPTZ;

ALTER TABLE gateway_replicas
    ADD COLUMN transport_tls_version  TEXT
        CHECK (transport_tls_version IN ('1.2', '1.3', 'unknown')),
    ADD COLUMN transport_key_exchange TEXT
        CHECK (transport_key_exchange IN ('X25519MLKEM768', 'SecP256r1MLKEM768', 'SecP384r1MLKEM1024',
                                          'x25519', 'secp256r1', 'secp384r1', 'secp521r1', 'unknown')),
    ADD COLUMN transport_reported_at  TIMESTAMPTZ;
