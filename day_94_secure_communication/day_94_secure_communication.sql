-- ============================================================
-- SECURE COMMUNICATION MANAGEMENT DATABASE
-- PostgreSQL 15+
--
-- Models:
-- Identities, devices, cryptographic sessions, key versions,
-- encrypted message envelopes, replay protection, audit events,
-- endpoint authorization and session lifecycle.
--
-- Requires: pgcrypto
-- ============================================================

BEGIN;

CREATE EXTENSION IF NOT EXISTS pgcrypto;

CREATE SCHEMA IF NOT EXISTS secure_comm;

SET search_path TO secure_comm, public;

-- ------------------------------------------------------------
-- ENUMERATED DOMAIN STATES
-- ------------------------------------------------------------

CREATE TYPE identity_status AS ENUM (
    'ACTIVE',
    'SUSPENDED',
    'REVOKED'
);

CREATE TYPE identity_role AS ENUM (
    'CLIENT',
    'SERVICE',
    'ADMINISTRATOR'
);

CREATE TYPE session_status AS ENUM (
    'PENDING',
    'ACTIVE',
    'EXPIRED',
    'REVOKED',
    'COMPROMISED'
);

CREATE TYPE message_status AS ENUM (
    'RECEIVED',
    'AUTHENTICATED',
    'REJECTED',
    'PROCESSED'
);

CREATE TYPE audit_severity AS ENUM (
    'INFO',
    'WARNING',
    'CRITICAL'
);

-- ------------------------------------------------------------
-- IDENTITIES
-- ------------------------------------------------------------

CREATE TABLE identities (
    identity_id UUID PRIMARY KEY DEFAULT gen_random_uuid(),

    identity_name VARCHAR(120) NOT NULL UNIQUE,

    role identity_role NOT NULL,

    status identity_status NOT NULL DEFAULT 'ACTIVE',

    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),

    CHECK (length(trim(identity_name)) > 0)
);

-- ------------------------------------------------------------
-- REGISTERED DEVICES
-- ------------------------------------------------------------

CREATE TABLE devices (
    device_id UUID PRIMARY KEY DEFAULT gen_random_uuid(),

    identity_id UUID NOT NULL
        REFERENCES identities(identity_id),

    device_name VARCHAR(120) NOT NULL,

    public_key_fingerprint CHAR(64) NOT NULL UNIQUE,

    algorithm VARCHAR(40) NOT NULL
        CHECK (algorithm IN ('X25519', 'ECDH-P256')),

    registered_at TIMESTAMPTZ NOT NULL DEFAULT now(),

    revoked_at TIMESTAMPTZ,

    UNIQUE(identity_id, device_name),

    CHECK (
        revoked_at IS NULL OR revoked_at >= registered_at
    )
);

CREATE INDEX idx_devices_identity
ON devices(identity_id);

-- ------------------------------------------------------------
-- CRYPTOGRAPHIC SESSIONS
-- Secret keys are deliberately not stored in this table.
-- ------------------------------------------------------------

CREATE TABLE communication_sessions (
    session_id UUID PRIMARY KEY DEFAULT gen_random_uuid(),

    sender_id UUID NOT NULL
        REFERENCES identities(identity_id),

    recipient_id UUID NOT NULL
        REFERENCES identities(identity_id),

    status session_status NOT NULL DEFAULT 'PENDING',

    cipher_suite VARCHAR(80) NOT NULL
        CHECK (
            cipher_suite IN (
                'TLS_AES_256_GCM_SHA384',
                'TLS_CHACHA20_POLY1305_SHA256',
                'AES_256_GCM'
            )
        ),

    key_version INTEGER NOT NULL DEFAULT 1
        CHECK (key_version > 0),

    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),

    expires_at TIMESTAMPTZ NOT NULL,

    revoked_at TIMESTAMPTZ,

    CHECK (sender_id <> recipient_id),

    CHECK (expires_at > created_at),

    CHECK (
        revoked_at IS NULL OR revoked_at >= created_at
    )
);

CREATE INDEX idx_sessions_sender_status
ON communication_sessions(sender_id, status);

CREATE INDEX idx_sessions_recipient_status
ON communication_sessions(recipient_id, status);

CREATE INDEX idx_sessions_expiration
ON communication_sessions(expires_at)
WHERE status = 'ACTIVE';

-- ------------------------------------------------------------
-- SESSION KEY VERSION HISTORY
-- Store key identifiers and metadata, not plaintext keys.
-- ------------------------------------------------------------

CREATE TABLE session_key_versions (
    key_version_id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,

    session_id UUID NOT NULL
        REFERENCES communication_sessions(session_id),

    version_number INTEGER NOT NULL,

    key_identifier VARCHAR(120) NOT NULL,

    algorithm VARCHAR(50) NOT NULL,

    activated_at TIMESTAMPTZ NOT NULL DEFAULT now(),

    retired_at TIMESTAMPTZ,

    UNIQUE(session_id, version_number),

    UNIQUE(key_identifier),

    CHECK (version_number > 0),

    CHECK (
        retired_at IS NULL OR retired_at >= activated_at
    )
);

-- ------------------------------------------------------------
-- MESSAGE ENVELOPES
--
-- The database stores ciphertext and authentication metadata.
-- Encryption and tag verification belong to the application
-- or trusted cryptographic transport layer.
-- ------------------------------------------------------------

CREATE TABLE secure_messages (
    message_id UUID PRIMARY KEY DEFAULT gen_random_uuid(),

    session_id UUID NOT NULL
        REFERENCES communication_sessions(session_id),

    sequence_number BIGINT NOT NULL
        CHECK (sequence_number > 0),

    sender_id UUID NOT NULL
        REFERENCES identities(identity_id),

    recipient_id UUID NOT NULL
        REFERENCES identities(identity_id),

    key_version INTEGER NOT NULL,

    nonce BYTEA NOT NULL,

    ciphertext BYTEA NOT NULL,

    authentication_tag BYTEA NOT NULL,

    status message_status NOT NULL DEFAULT 'RECEIVED',

    received_at TIMESTAMPTZ NOT NULL DEFAULT now(),

    processed_at TIMESTAMPTZ,

    UNIQUE(session_id, sequence_number),

    CHECK (octet_length(nonce) = 12),

    CHECK (octet_length(authentication_tag) = 16),

    CHECK (octet_length(ciphertext) <= 16384),

    CHECK (
        processed_at IS NULL OR processed_at >= received_at
    )
);

CREATE INDEX idx_messages_session_sequence
ON secure_messages(session_id, sequence_number DESC);

CREATE INDEX idx_messages_received
ON secure_messages(received_at DESC);

CREATE INDEX idx_messages_status
ON secure_messages(status);

-- ------------------------------------------------------------
-- SECURITY AUDIT
-- ------------------------------------------------------------

CREATE TABLE security_audit (
    audit_id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,

    session_id UUID
        REFERENCES communication_sessions(session_id),

    identity_id UUID
        REFERENCES identities(identity_id),

    event_type VARCHAR(80) NOT NULL,

    severity audit_severity NOT NULL DEFAULT 'INFO',

    event_details JSONB NOT NULL DEFAULT '{}'::jsonb,

    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),

    CHECK (jsonb_typeof(event_details) = 'object')
);

CREATE INDEX idx_audit_time
ON security_audit(created_at DESC);

CREATE INDEX idx_audit_critical
ON security_audit(severity, created_at DESC)
WHERE severity = 'CRITICAL';

CREATE INDEX idx_audit_event
ON security_audit(event_type);

-- ------------------------------------------------------------
-- IDENTITY VALIDATION
-- ------------------------------------------------------------

CREATE OR REPLACE FUNCTION validate_session_endpoints()
RETURNS TRIGGER
LANGUAGE plpgsql
AS $$
DECLARE
    sender_status identity_status;
    recipient_status identity_status;
BEGIN
    SELECT status
    INTO sender_status
    FROM identities
    WHERE identity_id = NEW.sender_id;

    SELECT status
    INTO recipient_status
    FROM identities
    WHERE identity_id = NEW.recipient_id;

    IF sender_status IS DISTINCT FROM 'ACTIVE' THEN
        RAISE EXCEPTION 'Sender identity is not active';
    END IF;

    IF recipient_status IS DISTINCT FROM 'ACTIVE' THEN
        RAISE EXCEPTION 'Recipient identity is not active';
    END IF;

    RETURN NEW;
END;
$$;

CREATE TRIGGER trg_validate_session_endpoints
BEFORE INSERT ON communication_sessions
FOR EACH ROW
EXECUTE FUNCTION validate_session_endpoints();

-- ------------------------------------------------------------
-- SESSION STATE TRANSITIONS
-- ------------------------------------------------------------

CREATE OR REPLACE FUNCTION enforce_session_transitions()
RETURNS TRIGGER
LANGUAGE plpgsql
AS $$
BEGIN
    IF OLD.status IN ('REVOKED', 'COMPROMISED', 'EXPIRED')
       AND NEW.status <> OLD.status THEN
        RAISE EXCEPTION 'Terminal session state cannot be reversed';
    END IF;

    IF OLD.status = 'ACTIVE'
       AND NEW.status = 'PENDING' THEN
        RAISE EXCEPTION 'Active session cannot return to pending';
    END IF;

    IF NEW.status = 'ACTIVE'
       AND NEW.expires_at <= now() THEN
        RAISE EXCEPTION 'Expired session cannot be activated';
    END IF;

    RETURN NEW;
END;
$$;

CREATE TRIGGER trg_session_transitions
BEFORE UPDATE ON communication_sessions
FOR EACH ROW
EXECUTE FUNCTION enforce_session_transitions();

-- ------------------------------------------------------------
-- MESSAGE ENDPOINT AND KEY VERSION VALIDATION
-- ------------------------------------------------------------

CREATE OR REPLACE FUNCTION validate_message()
RETURNS TRIGGER
LANGUAGE plpgsql
AS $$
DECLARE
    session_row communication_sessions%ROWTYPE;
BEGIN
    SELECT *
    INTO session_row
    FROM communication_sessions
    WHERE session_id = NEW.session_id
    FOR UPDATE;

    IF NOT FOUND THEN
        RAISE EXCEPTION 'Communication session not found';
    END IF;

    IF session_row.status <> 'ACTIVE' THEN
        RAISE EXCEPTION 'Session is not active';
    END IF;

    IF session_row.expires_at <= now() THEN
        RAISE EXCEPTION 'Session expired';
    END IF;

    IF NEW.sender_id <> session_row.sender_id
       OR NEW.recipient_id <> session_row.recipient_id THEN
        RAISE EXCEPTION 'Message endpoint mismatch';
    END IF;

    IF NEW.key_version <> session_row.key_version THEN
        RAISE EXCEPTION 'Invalid message key version';
    END IF;

    IF NOT EXISTS (
        SELECT 1
        FROM identities
        WHERE identity_id = NEW.sender_id
          AND status = 'ACTIVE'
    ) THEN
        RAISE EXCEPTION 'Sender identity unavailable';
    END IF;

    IF NOT EXISTS (
        SELECT 1
        FROM identities
        WHERE identity_id = NEW.recipient_id
          AND status = 'ACTIVE'
    ) THEN
        RAISE EXCEPTION 'Recipient identity unavailable';
    END IF;

    RETURN NEW;
END;
$$;

CREATE TRIGGER trg_validate_message
BEFORE INSERT ON secure_messages
FOR EACH ROW
EXECUTE FUNCTION validate_message();

-- ------------------------------------------------------------
-- AUDIT AUTOMATION
-- ------------------------------------------------------------

CREATE OR REPLACE FUNCTION audit_message_insert()
RETURNS TRIGGER
LANGUAGE plpgsql
AS $$
BEGIN
    INSERT INTO security_audit (
        session_id,
        identity_id,
        event_type,
        severity,
        event_details
    )
    VALUES (
        NEW.session_id,
        NEW.sender_id,
        'MESSAGE_RECEIVED',
        'INFO',
        jsonb_build_object(
            'message_id', NEW.message_id,
            'sequence', NEW.sequence_number,
            'key_version', NEW.key_version
        )
    );

    RETURN NEW;
END;
$$;

CREATE TRIGGER trg_audit_message
AFTER INSERT ON secure_messages
FOR EACH ROW
EXECUTE FUNCTION audit_message_insert();

-- ------------------------------------------------------------
-- SESSION CREATION PROCEDURE
-- ------------------------------------------------------------

CREATE OR REPLACE PROCEDURE activate_session(
    p_session_id UUID,
    p_key_identifier VARCHAR(120)
)
LANGUAGE plpgsql
AS $$
DECLARE
    current_session communication_sessions%ROWTYPE;
BEGIN
    SELECT *
    INTO current_session
    FROM communication_sessions
    WHERE session_id = p_session_id
    FOR UPDATE;

    IF NOT FOUND THEN
        RAISE EXCEPTION 'Unknown session';
    END IF;

    IF current_session.status <> 'PENDING' THEN
        RAISE EXCEPTION 'Session must be pending';
    END IF;

    IF current_session.expires_at <= now() THEN
        RAISE EXCEPTION 'Session expiration exceeded';
    END IF;

    INSERT INTO session_key_versions (
        session_id,
        version_number,
        key_identifier,
        algorithm
    )
    VALUES (
        p_session_id,
        current_session.key_version,
        p_key_identifier,
        'HKDF-SHA256'
    );

    UPDATE communication_sessions
    SET status = 'ACTIVE'
    WHERE session_id = p_session_id;

    INSERT INTO security_audit (
        session_id,
        event_type,
        event_details
    )
    VALUES (
        p_session_id,
        'SESSION_ACTIVATED',
        jsonb_build_object('key_identifier', p_key_identifier)
    );
END;
$$;

-- ------------------------------------------------------------
-- KEY ROTATION PROCEDURE
-- ------------------------------------------------------------

CREATE OR REPLACE PROCEDURE rotate_session_key(
    p_session_id UUID,
    p_new_key_identifier VARCHAR(120)
)
LANGUAGE plpgsql
AS $$
DECLARE
    current_session communication_sessions%ROWTYPE;
    new_version INTEGER;
BEGIN
    SELECT *
    INTO current_session
    FROM communication_sessions
    WHERE session_id = p_session_id
    FOR UPDATE;

    IF NOT FOUND OR current_session.status <> 'ACTIVE' THEN
        RAISE EXCEPTION 'Active session required';
    END IF;

    new_version := current_session.key_version + 1;

    UPDATE session_key_versions
    SET retired_at = now()
    WHERE session_id = p_session_id
      AND version_number = current_session.key_version
      AND retired_at IS NULL;

    INSERT INTO session_key_versions (
        session_id,
        version_number,
        key_identifier,
        algorithm
    )
    VALUES (
        p_session_id,
        new_version,
        p_new_key_identifier,
        'HKDF-SHA256'
    );

    UPDATE communication_sessions
    SET key_version = new_version
    WHERE session_id = p_session_id;

    INSERT INTO security_audit (
        session_id,
        event_type,
        event_details
    )
    VALUES (
        p_session_id,
        'KEY_ROTATED',
        jsonb_build_object('new_version', new_version)
    );
END;
$$;

-- ------------------------------------------------------------
-- MESSAGE PROCESSING FUNCTION
--
-- Processing is serialized per session through row locking.
-- Duplicate sequences are independently prevented by UNIQUE.
-- ------------------------------------------------------------

CREATE OR REPLACE FUNCTION process_message(
    p_message_id UUID
)
RETURNS BOOLEAN
LANGUAGE plpgsql
AS $$
DECLARE
    message_row secure_messages%ROWTYPE;
    expected_sequence BIGINT;
BEGIN
    SELECT *
    INTO message_row
    FROM secure_messages
    WHERE message_id = p_message_id
    FOR UPDATE;

    IF NOT FOUND THEN
        RAISE EXCEPTION 'Message not found';
    END IF;

    PERFORM 1
    FROM communication_sessions
    WHERE session_id = message_row.session_id
    FOR UPDATE;

    IF message_row.status <> 'RECEIVED' THEN
        RAISE EXCEPTION 'Message is not awaiting processing';
    END IF;

    SELECT COALESCE(MAX(sequence_number), 0) + 1
    INTO expected_sequence
    FROM secure_messages
    WHERE session_id = message_row.session_id
      AND status IN ('AUTHENTICATED', 'PROCESSED');

    IF message_row.sequence_number <> expected_sequence THEN
        UPDATE secure_messages
        SET status = 'REJECTED'
        WHERE message_id = p_message_id;

        INSERT INTO security_audit (
            session_id,
            identity_id,
            event_type,
            severity,
            event_details
        )
        VALUES (
            message_row.session_id,
            message_row.sender_id,
            'REPLAY_OR_SEQUENCE_FAILURE',
            'WARNING',
            jsonb_build_object(
                'received_sequence', message_row.sequence_number,
                'expected_sequence', expected_sequence
            )
        );

        RETURN FALSE;
    END IF;

    -- This database operation records protocol acceptance.
    -- Actual AEAD verification must occur in the trusted service.
    UPDATE secure_messages
    SET status = 'AUTHENTICATED'
    WHERE message_id = p_message_id;

    INSERT INTO security_audit (
        session_id,
        identity_id,
        event_type,
        event_details
    )
    VALUES (
        message_row.session_id,
        message_row.recipient_id,
        'MESSAGE_AUTHENTICATED',
        jsonb_build_object('sequence', message_row.sequence_number)
    );

    RETURN TRUE;
END;
$$;

-- ------------------------------------------------------------
-- SECURITY REPORTING VIEW
-- ------------------------------------------------------------

CREATE OR REPLACE VIEW active_session_report AS
SELECT
    s.session_id,
    sender.identity_name AS sender,
    recipient.identity_name AS recipient,
    s.cipher_suite,
    s.key_version,
    s.created_at,
    s.expires_at,
    COUNT(m.message_id) AS message_count,
    COUNT(*) FILTER (
        WHERE m.status = 'REJECTED'
    ) AS rejected_count
FROM communication_sessions s
JOIN identities sender
    ON sender.identity_id = s.sender_id
JOIN identities recipient
    ON recipient.identity_id = s.recipient_id
LEFT JOIN secure_messages m
    ON m.session_id = s.session_id
WHERE s.status = 'ACTIVE'
GROUP BY
    s.session_id,
    sender.identity_name,
    recipient.identity_name;

-- ------------------------------------------------------------
-- SECURITY EVENT AGGREGATION
-- ------------------------------------------------------------

CREATE OR REPLACE VIEW security_event_summary AS
SELECT
    event_type,
    severity,
    COUNT(*) AS event_count,
    MAX(created_at) AS latest_event
FROM security_audit
GROUP BY event_type, severity;

-- ------------------------------------------------------------
-- SAMPLE DATA
-- ------------------------------------------------------------

INSERT INTO identities (
    identity_name,
    role
)
VALUES
    ('client-gateway', 'CLIENT'),
    ('payment-service', 'SERVICE'),
    ('settlement-service', 'SERVICE'),
    ('security-admin', 'ADMINISTRATOR');

INSERT INTO devices (
    identity_id,
    device_name,
    public_key_fingerprint,
    algorithm
)
SELECT
    identity_id,
    identity_name || '-device',
    encode(
        digest(identity_name, 'sha256'),
        'hex'
    ),
    'X25519'
FROM identities;

-- Create pending sessions.
INSERT INTO communication_sessions (
    sender_id,
    recipient_id,
    cipher_suite,
    expires_at
)
SELECT
    sender.identity_id,
    recipient.identity_id,
    'TLS_AES_256_GCM_SHA384',
    now() + interval '1 hour'
FROM identities sender
JOIN identities recipient
    ON recipient.identity_name = 'payment-service'
WHERE sender.identity_name = 'client-gateway';

INSERT INTO communication_sessions (
    sender_id,
    recipient_id,
    cipher_suite,
    expires_at
)
SELECT
    sender.identity_id,
    recipient.identity_id,
    'TLS_CHACHA20_POLY1305_SHA256',
    now() + interval '1 hour'
FROM identities sender
JOIN identities recipient
    ON recipient.identity_name = 'settlement-service'
WHERE sender.identity_name = 'client-gateway';

-- Activate sessions and register key metadata.
DO $$
DECLARE
    current_id UUID;
BEGIN
    FOR current_id IN
        SELECT session_id
        FROM communication_sessions
    LOOP
        CALL activate_session(
            current_id,
            'kms-reference-' || current_id::text
        );
    END LOOP;
END;
$$;

-- Insert an authenticated ciphertext envelope.
-- The sample ciphertext is illustrative binary data.
INSERT INTO secure_messages (
    session_id,
    sequence_number,
    sender_id,
    recipient_id,
    key_version,
    nonce,
    ciphertext,
    authentication_tag
)
SELECT
    s.session_id,
    1,
    s.sender_id,
    s.recipient_id,
    s.key_version,
    decode('000102030405060708090a0b', 'hex'),
    convert_to('sample-ciphertext', 'UTF8'),
    decode('000102030405060708090a0b0c0d0e0f', 'hex')
FROM communication_sessions s
WHERE s.status = 'ACTIVE'
ORDER BY s.created_at
LIMIT 1;

-- Process the sample message.
SELECT process_message(message_id)
FROM secure_messages
WHERE sequence_number = 1;

-- ------------------------------------------------------------
-- KEY ROTATION EXAMPLE
-- ------------------------------------------------------------

DO $$
DECLARE
    current_id UUID;
BEGIN
    SELECT session_id
    INTO current_id
    FROM communication_sessions
    WHERE status = 'ACTIVE'
    ORDER BY created_at DESC
    LIMIT 1;

    IF current_id IS NOT NULL THEN
        CALL rotate_session_key(
            current_id,
            'kms-rotated-reference-' || current_id::text
        );
    END IF;
END;
$$;

-- ------------------------------------------------------------
-- RETRIEVAL
-- ------------------------------------------------------------

SELECT
    session_id,
    status,
    cipher_suite,
    key_version,
    expires_at
FROM communication_sessions
ORDER BY created_at DESC;

-- ------------------------------------------------------------
-- VALIDATION
-- ------------------------------------------------------------

SELECT
    m.message_id,
    m.sequence_number,
    m.status,
    s.status AS session_status,
    (
        m.sender_id = s.sender_id
        AND m.recipient_id = s.recipient_id
        AND m.key_version <= s.key_version
    ) AS metadata_consistent
FROM secure_messages m
JOIN communication_sessions s
    ON s.session_id = m.session_id;

-- ------------------------------------------------------------
-- AGGREGATION
-- ------------------------------------------------------------

SELECT
    status,
    COUNT(*) AS total_messages
FROM secure_messages
GROUP BY status
ORDER BY status;

-- ------------------------------------------------------------
-- ELIGIBILITY DETERMINATION
-- ------------------------------------------------------------

SELECT
    s.session_id,
    (
        s.status = 'ACTIVE'
        AND s.expires_at > now()
        AND sender.status = 'ACTIVE'
        AND recipient.status = 'ACTIVE'
    ) AS communication_eligible
FROM communication_sessions s
JOIN identities sender
    ON sender.identity_id = s.sender_id
JOIN identities recipient
    ON recipient.identity_id = s.recipient_id;

-- ------------------------------------------------------------
-- SECURITY REPORT
-- ------------------------------------------------------------

SELECT *
FROM security_event_summary
ORDER BY event_count DESC;

SELECT *
FROM active_session_report;

-- ------------------------------------------------------------
-- EXPIRED SESSION MAINTENANCE
-- ------------------------------------------------------------

UPDATE communication_sessions
SET status = 'EXPIRED'
WHERE status = 'ACTIVE'
  AND expires_at <= now();

COMMIT;

-- ------------------------------------------------------------
-- OPERATIONAL SECURITY NOTES
--
-- 1. Do not store plaintext cryptographic keys in PostgreSQL.
-- 2. Keep private keys in a protected key-management system.
-- 3. Enforce TLS 1.3 at the application transport layer.
-- 4. Verify AES-GCM tags before marking messages authenticated.
-- 5. Use transactional sequence enforcement for replay protection.
-- 6. Restrict audit-table UPDATE and DELETE permissions.
-- 7. Use separate database roles for ingestion and administration.
-- 8. Database metadata validation is not a substitute for
--    cryptographic verification.
-- ------------------------------------------------------------
