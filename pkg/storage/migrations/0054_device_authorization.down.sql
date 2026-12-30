-- Reverses 0054.
--
-- Device sessions are dropped rather than converted to browser
-- sessions: they were issued under a permission ceiling (api#375) that
-- does not exist on this side of the migration, so keeping them would
-- silently widen what each one can do.

BEGIN;

DELETE FROM sessions WHERE kind = 'device';

DROP TABLE IF EXISTS device_authorizations;

DROP INDEX IF EXISTS sessions_kind_user_idx;

ALTER TABLE sessions DROP CONSTRAINT IF EXISTS sessions_kind_check;

ALTER TABLE sessions DROP COLUMN IF EXISTS kind;

COMMIT;
