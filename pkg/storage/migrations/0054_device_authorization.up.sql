-- 0054: Device authorization grant for headless clients (api#374).
--
-- A headless client (the MCP server in secrets-bridge/mcp) cannot
-- complete the browser handshake that produces `sb_session`, and there
-- is no user-level API token by design (api#191: the session cookie is
-- the only user credential, so logout, revocation and expiry apply to
-- every way in).
--
-- RFC 8628 fits that shape. The client starts a flow, the developer
-- approves it in a browser where login and MFA already work, and the
-- client ends up holding an ordinary session. The property preserved is
-- not "the credential is a cookie" but "the credential is a session, so
-- revoking it works".
--
--   * sessions.kind separates a browser session from one a headless
--     client holds. api#375 puts a permission ceiling on the latter,
--     and the account page lists them so a developer can revoke a
--     laptop they no longer have.
--
--   * device_authorizations is the short-lived handshake state. Both
--     codes are stored as SHA-256, never plaintext. The device_code is
--     32 bytes from crypto/rand and is the real secret. The user_code
--     is deliberately short so a person can type it, so its hash is
--     brute-forceable and is defence in depth rather than a boundary;
--     the protections that carry weight are its short lifetime, its
--     single use, and the rate limit on the approval lookup.
--
-- An authorization reaching `redeemed` keeps its row for the audit
-- trail. State never moves backwards.

BEGIN;

ALTER TABLE sessions
    ADD COLUMN kind TEXT NOT NULL DEFAULT 'browser';

ALTER TABLE sessions
    ADD CONSTRAINT sessions_kind_check CHECK (kind IN ('browser', 'device'));

CREATE INDEX sessions_kind_user_idx ON sessions (kind, user_id);

CREATE TABLE device_authorizations (
    id               UUID        NOT NULL PRIMARY KEY DEFAULT gen_random_uuid(),
    device_code_hash BYTEA       NOT NULL UNIQUE,
    user_code_hash   BYTEA       NOT NULL UNIQUE,
    client_name      TEXT        NOT NULL,
    requested_scope  JSONB       NOT NULL DEFAULT '[]',
    state            TEXT        NOT NULL DEFAULT 'pending',
    decided_by       UUID        REFERENCES local_users (id) ON DELETE SET NULL,
    decided_at       TIMESTAMPTZ,
    session_id       UUID        REFERENCES sessions (id) ON DELETE SET NULL,
    created_at       TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at       TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    expires_at       TIMESTAMPTZ NOT NULL,
    last_polled_at   TIMESTAMPTZ,

    CONSTRAINT device_authorizations_state_check
        CHECK (state IN ('pending', 'approved', 'denied', 'redeemed', 'expired')),

    -- Any row a person ruled on records WHEN it was ruled on. Denials
    -- are recorded the same way as approvals, which is why the pair is
    -- `decided_*` rather than `approved_*`.
    --
    -- WHO is deliberately not required: decided_by is a reference that
    -- goes NULL when the account is deleted, and the audit trail keeps
    -- the identity either way. Requiring it would make a user who had
    -- ever approved a device undeletable.
    CONSTRAINT device_authorizations_decided_at_present
        CHECK (
            state NOT IN ('approved', 'denied', 'redeemed')
            OR decided_at IS NOT NULL
        ),

    -- Only a redeemed row ever names a session. The converse is not
    -- required: deleting a user cascades to their sessions, which nulls
    -- this reference, and the row stays for the audit trail rather than
    -- blocking the delete.
    CONSTRAINT device_authorizations_session_only_when_redeemed
        CHECK (session_id IS NULL OR state = 'redeemed')
);

CREATE INDEX device_authorizations_state_expires_idx
    ON device_authorizations (state, expires_at);

CREATE TRIGGER device_authorizations_touch_updated_at
    BEFORE UPDATE ON device_authorizations
    FOR EACH ROW EXECUTE FUNCTION touch_updated_at();

COMMIT;
