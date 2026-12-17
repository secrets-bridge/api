-- 0053 — add 'aws-ps' to provider_connections.type.
--
-- AWS Systems Manager Parameter Store (core#45). It is a separate
-- provider type rather than a flag on 'aws-sm' because the two differ in
-- ways that reach the data model: a parameter has a Type and only
-- SecureString is encrypted, names form a path hierarchy that is the
-- scope boundary, and tags are not returned with metadata.
--
-- The agent registers the resolver in agent#67, so this type is
-- reachable rather than advertised and unusable, which is what happened
-- to gcp-sm and azure-kv.

BEGIN;

ALTER TABLE provider_connections DROP CONSTRAINT provider_connections_type_check;
ALTER TABLE provider_connections ADD CONSTRAINT provider_connections_type_check
    CHECK (type IN ('aws-sm', 'aws-ps', 'vault', 'gcp-sm', 'azure-kv', 'kubernetes'));

COMMIT;
