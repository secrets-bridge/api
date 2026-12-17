-- Reverting leaves any stored aws-ps row violating the restored CHECK,
-- so those rows have to go first. A provider connection carries no
-- secret value, only connection metadata, but it may be referenced by
-- agents and secret rows; the cascade is deliberate and the reason this
-- down migration is not a quiet no-op.

BEGIN;

DELETE FROM provider_connections WHERE type = 'aws-ps';

ALTER TABLE provider_connections DROP CONSTRAINT provider_connections_type_check;
ALTER TABLE provider_connections ADD CONSTRAINT provider_connections_type_check
    CHECK (type IN ('aws-sm', 'vault', 'gcp-sm', 'azure-kv', 'kubernetes'));

COMMIT;
