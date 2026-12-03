-- 0052: Link a phone from the console (api#353).
--
--   * device_pairings: one "Link a phone" attempt. The console shows a
--     one-time code (stored as its SHA-256, 2 minutes, single use). The
--     phone claims it and gets a poll token (SHA-256 only). The person
--     confirms on the console after comparing a short match code, and
--     only then can the phone collect its session, once.
--   * user_devices: a linked phone and the session it holds. Removing
--     the device revokes that session and nothing else.
--
-- New tables only; `sessions` is unchanged.

BEGIN;

CREATE TABLE device_pairings (
    id           uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    user_id      uuid NOT NULL REFERENCES local_users(id) ON DELETE CASCADE,
    code_hash    bytea NOT NULL UNIQUE,
    status       text NOT NULL DEFAULT 'pending'
                 CHECK (status IN ('pending', 'claimed', 'confirmed', 'delivered', 'cancelled')),
    device_name  text,
    platform     text,
    match_code   text,
    poll_hash    bytea,
    device_id    uuid,
    expires_at   timestamptz NOT NULL,
    created_at   timestamptz NOT NULL DEFAULT now(),
    claimed_at   timestamptz,
    confirmed_at timestamptz,
    delivered_at timestamptz
);
CREATE INDEX device_pairings_user_idx ON device_pairings (user_id, created_at DESC);

CREATE TABLE user_devices (
    id         uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    user_id    uuid NOT NULL REFERENCES local_users(id) ON DELETE CASCADE,
    session_id uuid NOT NULL REFERENCES sessions(id) ON DELETE CASCADE,
    name       text NOT NULL,
    platform   text NOT NULL,
    created_at timestamptz NOT NULL DEFAULT now(),
    removed_at timestamptz
);
CREATE INDEX user_devices_user_idx ON user_devices (user_id) WHERE removed_at IS NULL;

COMMIT;
