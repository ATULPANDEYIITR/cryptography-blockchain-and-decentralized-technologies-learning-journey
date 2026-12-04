/*
 * AUTHENTICATION AND SECURE COMMUNICATION PROTOCOLS
 *
 * PostgreSQL 15+
 *
 * Models:
 * - User identities
 * - Password credential metadata
 * - Authentication factors
 * - Authentication attempts
 * - Multi-factor authentication events
 * - Session lifecycle
 * - Role-based authorization
 * - Permissions and role assignments
 * - TLS connections
 * - Certificate records
 * - Authenticated messages
 * - Replay prevention
 * - Security audit events
 * - Authentication and communication policies
 *
 * Password hashing and cryptographic signature verification must
 * occur in trusted application or cryptographic services.
 *
 * Password hashes are never stored as plaintext.
 */

BEGIN;

CREATE SCHEMA IF NOT EXISTS secure_system;

SET search_path TO secure_system, public;

CREATE EXTENSION IF NOT EXISTS pgcrypto;

-- ============================================================
-- ENUMERATIONS
-- ============================================================

CREATE TYPE account_status AS ENUM (
    'ACTIVE',
    'LOCKED',
    'DISABLED'
);

CREATE TYPE authentication_factor_type AS ENUM (
    'PASSWORD',
    'TOTP',
    'HARDWARE_KEY',
    'CLIENT_CERTIFICATE'
);

CREATE TYPE authentication_outcome AS ENUM (
    'SUCCESS',
    'FAILURE',
    'RATE_LIMITED',
    'MFA_REQUIRED',
    'LOCKED'
);

CREATE TYPE session_status AS ENUM (
    'ACTIVE',
    'REVOKED',
    'EXPIRED'
);

CREATE TYPE tls_protocol AS ENUM (
    'TLS_1_0',
    'TLS_1_1',
    'TLS_1_2',
    'TLS_1_3'
);

CREATE TYPE connection_status AS ENUM (
    'PENDING',
    'ESTABLISHED',
    'REJECTED',
    'CLOSED'
);

CREATE TYPE certificate_status AS ENUM (
    'VALID',
    'EXPIRED',
    'REVOKED',
    'UNTRUSTED'
);

CREATE TYPE message_status AS ENUM (
    'RECEIVED',
    'VERIFIED',
    'REJECTED'
);

-- ============================================================
-- USERS AND CREDENTIALS
-- ============================================================

CREATE TABLE users (
    user_id UUID PRIMARY KEY DEFAULT gen_random_uuid(),

    username VARCHAR(64) NOT NULL UNIQUE,

    email VARCHAR(254) NOT NULL UNIQUE,

    status account_status NOT NULL DEFAULT 'ACTIVE',

    failed_attempts INTEGER NOT NULL DEFAULT 0,

    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),

    updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),

    CONSTRAINT username_format
        CHECK (username ~ '^[a-zA-Z0-9_]{3,64}$'),

    CONSTRAINT email_nonempty
        CHECK (length(trim(email)) > 0),

    CONSTRAINT failed_attempts_nonnegative
        CHECK (failed_attempts >= 0)
);

CREATE TABLE password_credentials (
    credential_id UUID PRIMARY KEY DEFAULT gen_random_uuid(),

    user_id UUID NOT NULL UNIQUE
        REFERENCES users(user_id) ON DELETE CASCADE,

    algorithm VARCHAR(32) NOT NULL,

    password_hash TEXT NOT NULL,

    salt TEXT NOT NULL,

    work_factor INTEGER NOT NULL,

    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),

    last_changed_at TIMESTAMPTZ NOT NULL DEFAULT now(),

    CONSTRAINT supported_password_algorithm
        CHECK (algorithm IN ('ARGON2ID', 'SCRYPT', 'PBKDF2')),

    CONSTRAINT password_hash_nonempty
        CHECK (length(password_hash) > 0),

    CONSTRAINT salt_nonempty
        CHECK (length(salt) > 0),

    CONSTRAINT valid_work_factor
        CHECK (work_factor > 0)
);

-- ============================================================
-- ROLES AND PERMISSIONS
-- ============================================================

CREATE TABLE roles (
    role_id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,

    role_name VARCHAR(40) NOT NULL UNIQUE,

    description TEXT NOT NULL
);

CREATE TABLE permissions (
    permission_id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,

    permission_name VARCHAR(100) NOT NULL UNIQUE,

    description TEXT NOT NULL
);

CREATE TABLE user_roles (
    user_id UUID NOT NULL
        REFERENCES users(user_id) ON DELETE CASCADE,

    role_id BIGINT NOT NULL
        REFERENCES roles(role_id) ON DELETE CASCADE,

    assigned_at TIMESTAMPTZ NOT NULL DEFAULT now(),

    assigned_by UUID
        REFERENCES users(user_id) ON DELETE SET NULL,

    PRIMARY KEY (user_id, role_id)
);

CREATE TABLE role_permissions (
    role_id BIGINT NOT NULL
        REFERENCES roles(role_id) ON DELETE CASCADE,

    permission_id BIGINT NOT NULL
        REFERENCES permissions(permission_id) ON DELETE CASCADE,

    PRIMARY KEY (role_id, permission_id)
);

-- ============================================================
-- AUTHENTICATION FACTORS
-- ============================================================

CREATE TABLE authentication_factors (
    factor_id UUID PRIMARY KEY DEFAULT gen_random_uuid(),

    user_id UUID NOT NULL
        REFERENCES users(user_id) ON DELETE CASCADE,

    factor_type authentication_factor_type NOT NULL,

    secret_reference TEXT,

    verified BOOLEAN NOT NULL DEFAULT FALSE,

    enabled BOOLEAN NOT NULL DEFAULT TRUE,

    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),

    last_used_at TIMESTAMPTZ,

    CONSTRAINT valid_secret_reference
        CHECK (
            factor_type = 'PASSWORD'
            OR secret_reference IS NOT NULL
        )
);

CREATE INDEX idx_authentication_factors_user
    ON authentication_factors(user_id, enabled);

-- ============================================================
-- AUTHENTICATION POLICY
-- ============================================================

CREATE TABLE authentication_policies (
    policy_id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,

    policy_name VARCHAR(100) NOT NULL UNIQUE,

    require_mfa BOOLEAN NOT NULL DEFAULT TRUE,

    maximum_failed_attempts INTEGER NOT NULL DEFAULT 5,

    session_lifetime_seconds INTEGER NOT NULL DEFAULT 1800,

    minimum_password_length INTEGER NOT NULL DEFAULT 12,

    require_tls BOOLEAN NOT NULL DEFAULT TRUE,

    minimum_tls_version tls_protocol NOT NULL DEFAULT 'TLS_1_2',

    enabled BOOLEAN NOT NULL DEFAULT TRUE,

    CONSTRAINT valid_failed_attempt_limit
        CHECK (maximum_failed_attempts BETWEEN 1 AND 100),

    CONSTRAINT valid_session_lifetime
        CHECK (session_lifetime_seconds BETWEEN 60 AND 86400),

    CONSTRAINT valid_password_length
        CHECK (minimum_password_length BETWEEN 8 AND 1024)
);

-- ============================================================
-- AUTHENTICATION EVENTS
-- ============================================================

CREATE TABLE authentication_attempts (
    attempt_id UUID PRIMARY KEY DEFAULT gen_random_uuid(),

    user_id UUID
        REFERENCES users(user_id) ON DELETE SET NULL,

    attempted_username VARCHAR(64) NOT NULL,

    source_ip INET NOT NULL,

    outcome authentication_outcome NOT NULL,

    failure_reason VARCHAR(255),

    attempted_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX idx_authentication_attempts_user_time
    ON authentication_attempts(user_id, attempted_at DESC);

CREATE INDEX idx_authentication_attempts_source_time
    ON authentication_attempts(source_ip, attempted_at DESC);

CREATE INDEX idx_authentication_failures
    ON authentication_attempts(source_ip, attempted_at DESC)
    WHERE outcome IN ('FAILURE', 'RATE_LIMITED', 'LOCKED');

-- ============================================================
-- SESSIONS
-- ============================================================

CREATE TABLE sessions (
    session_id UUID PRIMARY KEY DEFAULT gen_random_uuid(),

    user_id UUID NOT NULL
        REFERENCES users(user_id) ON DELETE CASCADE,

    token_hash TEXT NOT NULL UNIQUE,

    status session_status NOT NULL DEFAULT 'ACTIVE',

    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),

    expires_at TIMESTAMPTZ NOT NULL,

    last_activity_at TIMESTAMPTZ NOT NULL DEFAULT now(),

    revoked_at TIMESTAMPTZ,

    CONSTRAINT valid_session_expiration
        CHECK (expires_at > created_at),

    CONSTRAINT valid_revocation_time
        CHECK (
            (status = 'REVOKED' AND revoked_at IS NOT NULL)
            OR
            (status <> 'REVOKED' AND revoked_at IS NULL)
        )
);

CREATE INDEX idx_sessions_user_status
    ON sessions(user_id, status);

CREATE INDEX idx_sessions_expiration
    ON sessions(expires_at)
    WHERE status = 'ACTIVE';

-- ============================================================
-- CERTIFICATES AND TLS CONNECTIONS
-- ============================================================

CREATE TABLE certificates (
    certificate_id UUID PRIMARY KEY DEFAULT gen_random_uuid(),

    subject VARCHAR(255) NOT NULL,

    issuer VARCHAR(255) NOT NULL,

    serial_number VARCHAR(128) NOT NULL UNIQUE,

    fingerprint_sha256 VARCHAR(64) NOT NULL UNIQUE,

    not_before TIMESTAMPTZ NOT NULL,

    not_after TIMESTAMPTZ NOT NULL,

    status certificate_status NOT NULL DEFAULT 'VALID',

    revoked_at TIMESTAMPTZ,

    CONSTRAINT valid_certificate_period
        CHECK (not_after > not_before),

    CONSTRAINT valid_fingerprint
        CHECK (fingerprint_sha256 ~ '^[a-fA-F0-9]{64}$')
);

CREATE TABLE tls_connections (
    connection_id UUID PRIMARY KEY DEFAULT gen_random_uuid(),

    user_id UUID
        REFERENCES users(user_id) ON DELETE SET NULL,

    certificate_id UUID
        REFERENCES certificates(certificate_id) ON DELETE SET NULL,

    protocol tls_protocol NOT NULL,

    cipher_suite VARCHAR(150) NOT NULL,

    hostname VARCHAR(253) NOT NULL,

    hostname_verified BOOLEAN NOT NULL DEFAULT FALSE,

    certificate_verified BOOLEAN NOT NULL DEFAULT FALSE,

    peer_authenticated BOOLEAN NOT NULL DEFAULT FALSE,

    forward_secrecy BOOLEAN NOT NULL DEFAULT FALSE,

    status connection_status NOT NULL DEFAULT 'PENDING',

    established_at TIMESTAMPTZ,

    closed_at TIMESTAMPTZ,

    CONSTRAINT valid_connection_dates
        CHECK (
            closed_at IS NULL
            OR established_at IS NULL
            OR closed_at >= established_at
        )
);

CREATE INDEX idx_tls_connections_user
    ON tls_connections(user_id, established_at DESC);

-- ============================================================
-- SECURE COMMUNICATION MESSAGES
-- ============================================================

CREATE TABLE communication_messages (
    message_id UUID PRIMARY KEY DEFAULT gen_random_uuid(),

    sender_id UUID
        REFERENCES users(user_id) ON DELETE SET NULL,

    receiver_id UUID
        REFERENCES users(user_id) ON DELETE SET NULL,

    nonce VARCHAR(128) NOT NULL,

    payload_digest VARCHAR(64) NOT NULL,

    authentication_tag TEXT NOT NULL,

    status message_status NOT NULL DEFAULT 'RECEIVED',

    received_at TIMESTAMPTZ NOT NULL DEFAULT now(),

    verified_at TIMESTAMPTZ,

    CONSTRAINT unique_sender_nonce
        UNIQUE (sender_id, nonce),

    CONSTRAINT valid_payload_digest
        CHECK (payload_digest ~ '^[a-fA-F0-9]{64}$'),

    CONSTRAINT valid_authentication_tag
        CHECK (length(authentication_tag) > 0),

    CONSTRAINT valid_message_verification_time
        CHECK (
            (status = 'VERIFIED' AND verified_at IS NOT NULL)
            OR
            (status <> 'VERIFIED' AND verified_at IS NULL)
        )
);

CREATE INDEX idx_messages_receiver_time
    ON communication_messages(receiver_id, received_at DESC);

-- ============================================================
-- SECURITY AUDIT
-- ============================================================

CREATE TABLE security_audit (
    audit_id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,

    user_id UUID
        REFERENCES users(user_id) ON DELETE SET NULL,

    event_type VARCHAR(100) NOT NULL,

    outcome VARCHAR(30) NOT NULL,

    source_ip INET,

    details JSONB NOT NULL DEFAULT '{}'::jsonb,

    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX idx_security_audit_user_time
    ON security_audit(user_id, created_at DESC);

CREATE INDEX idx_security_audit_event
    ON security_audit(event_type, created_at DESC);

CREATE INDEX idx_security_audit_details
    ON security_audit USING GIN(details);

-- ============================================================
-- ACCOUNT LOCKING TRIGGER
-- ============================================================

CREATE OR REPLACE FUNCTION enforce_account_lock()
RETURNS TRIGGER
LANGUAGE plpgsql
AS $$
BEGIN
    IF NEW.failed_attempts >= 5
       AND NEW.status = 'ACTIVE' THEN

        NEW.status := 'LOCKED';

        NEW.updated_at := now();

    END IF;

    RETURN NEW;
END;
$$;

CREATE TRIGGER trg_enforce_account_lock
BEFORE UPDATE OF failed_attempts
ON users
FOR EACH ROW
EXECUTE FUNCTION enforce_account_lock();

-- ============================================================
-- SESSION VALIDATION FUNCTION
-- ============================================================

CREATE OR REPLACE FUNCTION validate_session(
    p_session_id UUID
)
RETURNS BOOLEAN
LANGUAGE plpgsql
AS $$
DECLARE
    v_session sessions%ROWTYPE;
    v_user_status account_status;
BEGIN
    SELECT *
    INTO v_session
    FROM sessions
    WHERE session_id = p_session_id
    FOR UPDATE;

    IF NOT FOUND THEN
        RETURN FALSE;
    END IF;

    IF v_session.status <> 'ACTIVE' THEN
        RETURN FALSE;
    END IF;

    IF now() >= v_session.expires_at THEN

        UPDATE sessions
        SET status = 'EXPIRED'
        WHERE session_id = p_session_id;

        RETURN FALSE;
    END IF;

    SELECT status
    INTO v_user_status
    FROM users
    WHERE user_id = v_session.user_id;

    IF v_user_status IS DISTINCT FROM 'ACTIVE' THEN
        RETURN FALSE;
    END IF;

    UPDATE sessions
    SET last_activity_at = now()
    WHERE session_id = p_session_id;

    RETURN TRUE;
END;
$$;

-- ============================================================
-- AUTHENTICATION ATTEMPT PROCESSING
-- ============================================================

CREATE OR REPLACE FUNCTION record_authentication_attempt(
    p_username VARCHAR(64),
    p_source_ip INET,
    p_success BOOLEAN
)
RETURNS authentication_outcome
LANGUAGE plpgsql
AS $$
DECLARE
    v_user users%ROWTYPE;
    v_outcome authentication_outcome;
    v_recent_failures BIGINT;
BEGIN
    SELECT *
    INTO v_user
    FROM users
    WHERE username = lower(trim(p_username))
    FOR UPDATE;

    IF NOT FOUND THEN
        v_outcome := 'FAILURE';

        INSERT INTO authentication_attempts (
            attempted_username,
            source_ip,
            outcome,
            failure_reason
        )
        VALUES (
            lower(trim(p_username)),
            p_source_ip,
            v_outcome,
            'Unknown account'
        );

        RETURN v_outcome;
    END IF;

    IF v_user.status <> 'ACTIVE' THEN
        v_outcome := 'LOCKED';

        INSERT INTO authentication_attempts (
            user_id,
            attempted_username,
            source_ip,
            outcome,
            failure_reason
        )
        VALUES (
            v_user.user_id,
            v_user.username,
            p_source_ip,
            v_outcome,
            'Account unavailable'
        );

        RETURN v_outcome;
    END IF;

    SELECT count(*)
    INTO v_recent_failures
    FROM authentication_attempts
    WHERE source_ip = p_source_ip
      AND outcome IN ('FAILURE', 'RATE_LIMITED')
      AND attempted_at > now() - interval '1 minute';

    IF v_recent_failures >= 10 THEN
        v_outcome := 'RATE_LIMITED';

    ELSIF p_success THEN
        v_outcome := 'SUCCESS';

        UPDATE users
        SET failed_attempts = 0,
            updated_at = now()
        WHERE user_id = v_user.user_id;

    ELSE
        v_outcome := 'FAILURE';

        UPDATE users
        SET failed_attempts = failed_attempts + 1,
            updated_at = now()
        WHERE user_id = v_user.user_id;
    END IF;

    INSERT INTO authentication_attempts (
        user_id,
        attempted_username,
        source_ip,
        outcome
    )
    VALUES (
        v_user.user_id,
        v_user.username,
        p_source_ip,
        v_outcome
    );

    RETURN v_outcome;
END;
$$;

-- ============================================================
-- ROLE-BASED AUTHORIZATION FUNCTION
-- ============================================================

CREATE OR REPLACE FUNCTION authorize_user(
    p_user_id UUID,
    p_permission VARCHAR(100)
)
RETURNS BOOLEAN
LANGUAGE plpgsql
AS $$
BEGIN
    RETURN EXISTS (
        SELECT 1
        FROM users u
        JOIN user_roles ur
            ON ur.user_id = u.user_id
        JOIN roles r
            ON r.role_id = ur.role_id
        JOIN role_permissions rp
            ON rp.role_id = r.role_id
        JOIN permissions p
            ON p.permission_id = rp.permission_id
        WHERE u.user_id = p_user_id
          AND u.status = 'ACTIVE'
          AND p.permission_name = p_permission
    );
END;
$$;

-- ============================================================
-- TLS CONNECTION POLICY FUNCTION
-- ============================================================

CREATE OR REPLACE FUNCTION validate_tls_connection(
    p_connection_id UUID
)
RETURNS BOOLEAN
LANGUAGE plpgsql
AS $$
DECLARE
    v_connection tls_connections%ROWTYPE;
    v_certificate certificates%ROWTYPE;
BEGIN
    SELECT *
    INTO v_connection
    FROM tls_connections
    WHERE connection_id = p_connection_id;

    IF NOT FOUND THEN
        RETURN FALSE;
    END IF;

    IF v_connection.protocol NOT IN ('TLS_1_2', 'TLS_1_3') THEN
        RETURN FALSE;
    END IF;

    IF NOT v_connection.hostname_verified
       OR NOT v_connection.certificate_verified
       OR NOT v_connection.peer_authenticated
       OR NOT v_connection.forward_secrecy THEN
        RETURN FALSE;
    END IF;

    IF v_connection.certificate_id IS NULL THEN
        RETURN FALSE;
    END IF;

    SELECT *
    INTO v_certificate
    FROM certificates
    WHERE certificate_id = v_connection.certificate_id;

    IF NOT FOUND THEN
        RETURN FALSE;
    END IF;

    IF v_certificate.status <> 'VALID'
       OR now() < v_certificate.not_before
       OR now() >= v_certificate.not_after THEN
        RETURN FALSE;
    END IF;

    UPDATE tls_connections
    SET status = 'ESTABLISHED',
        established_at = now()
    WHERE connection_id = p_connection_id;

    RETURN TRUE;
END;
$$;

-- ============================================================
-- MESSAGE VERIFICATION WORKFLOW
-- ============================================================

CREATE OR REPLACE FUNCTION mark_message_verified(
    p_message_id UUID,
    p_cryptographic_verification_passed BOOLEAN
)
RETURNS BOOLEAN
LANGUAGE plpgsql
AS $$
DECLARE
    v_message communication_messages%ROWTYPE;
BEGIN
    SELECT *
    INTO v_message
    FROM communication_messages
    WHERE message_id = p_message_id
    FOR UPDATE;

    IF NOT FOUND THEN
        RETURN FALSE;
    END IF;

    IF v_message.status <> 'RECEIVED' THEN
        RETURN FALSE;
    END IF;

    IF NOT p_cryptographic_verification_passed THEN

        UPDATE communication_messages
        SET status = 'REJECTED'
        WHERE message_id = p_message_id;

        RETURN FALSE;
    END IF;

    UPDATE communication_messages
    SET status = 'VERIFIED',
        verified_at = now()
    WHERE message_id = p_message_id;

    RETURN TRUE;
END;
$$;

-- ============================================================
-- SESSION CLEANUP PROCEDURE
-- ============================================================

CREATE OR REPLACE PROCEDURE expire_sessions()
LANGUAGE plpgsql
AS $$
BEGIN
    UPDATE sessions
    SET status = 'EXPIRED'
    WHERE status = 'ACTIVE'
      AND expires_at <= now();
END;
$$;

-- ============================================================
-- REPORTING VIEW
-- ============================================================

CREATE OR REPLACE VIEW authentication_security_report AS
SELECT
    u.user_id,
    u.username,
    u.status AS account_status,
    u.failed_attempts,

    count(a.attempt_id) AS total_attempts,

    count(a.attempt_id)
        FILTER (WHERE a.outcome = 'SUCCESS')
        AS successful_attempts,

    count(a.attempt_id)
        FILTER (WHERE a.outcome = 'FAILURE')
        AS failed_attempts_recorded,

    count(a.attempt_id)
        FILTER (WHERE a.outcome = 'RATE_LIMITED')
        AS rate_limited_attempts,

    max(a.attempted_at) AS last_authentication_attempt

FROM users u

LEFT JOIN authentication_attempts a
    ON a.user_id = u.user_id

GROUP BY
    u.user_id,
    u.username,
    u.status,
    u.failed_attempts;

-- ============================================================
-- INITIAL POLICY AND PERMISSION DATA
-- ============================================================

INSERT INTO roles (role_name, description)
VALUES
    ('USER', 'Standard application user'),
    ('ADMIN', 'Privileged administrative identity'),
    ('SERVICE', 'Machine-to-machine service identity')
ON CONFLICT (role_name) DO NOTHING;

INSERT INTO permissions (permission_name, description)
VALUES
    ('profile:read', 'Read own profile'),
    ('profile:update', 'Update own profile'),
    ('user:read', 'Read user records'),
    ('user:disable', 'Disable user accounts'),
    ('audit:read', 'Read security audit events'),
    ('api:read', 'Read service API resources'),
    ('api:write', 'Write service API resources')
ON CONFLICT (permission_name) DO NOTHING;

INSERT INTO role_permissions (role_id, permission_id)
SELECT r.role_id, p.permission_id
FROM roles r
JOIN permissions p
    ON (
        (r.role_name = 'USER'
            AND p.permission_name IN (
                'profile:read',
                'profile:update'
            ))
        OR
        (r.role_name = 'ADMIN'
            AND p.permission_name IN (
                'profile:read',
                'profile:update',
                'user:read',
                'user:disable',
                'audit:read'
            ))
        OR
        (r.role_name = 'SERVICE'
            AND p.permission_name IN (
                'api:read',
                'api:write'
            ))
    )
ON CONFLICT DO NOTHING;

INSERT INTO authentication_policies (
    policy_name,
    require_mfa,
    maximum_failed_attempts,
    session_lifetime_seconds,
    minimum_password_length,
    require_tls,
    minimum_tls_version
)
VALUES (
    'ENTERPRISE_DEFAULT',
    TRUE,
    5,
    1800,
    12,
    TRUE,
    'TLS_1_2'
)
ON CONFLICT (policy_name) DO NOTHING;

-- ============================================================
-- SAMPLE USERS
-- ============================================================

INSERT INTO users (
    username,
    email,
    status
)
VALUES
    ('secure_user', 'secure_user@example.org', 'ACTIVE'),
    ('security_admin', 'security_admin@example.org', 'ACTIVE'),
    ('service_account', 'service@example.org', 'ACTIVE')
ON CONFLICT (username) DO NOTHING;

INSERT INTO user_roles (user_id, role_id)
SELECT u.user_id, r.role_id
FROM users u
JOIN roles r
    ON (
        (u.username = 'secure_user' AND r.role_name = 'USER')
        OR
        (u.username = 'security_admin' AND r.role_name = 'ADMIN')
        OR
        (u.username = 'service_account' AND r.role_name = 'SERVICE')
    )
ON CONFLICT DO NOTHING;

-- Demonstration credential metadata.
-- These are illustrative encoded values, not real usable credentials.
INSERT INTO password_credentials (
    user_id,
    algorithm,
    password_hash,
    salt,
    work_factor
)
SELECT
    user_id,
    'ARGON2ID',
    'DEMO_HASH_REPLACE_WITH_APPLICATION_GENERATED_HASH',
    'DEMO_SALT_REPLACE_WITH_APPLICATION_GENERATED_SALT',
    3
FROM users
WHERE username IN (
    'secure_user',
    'security_admin',
    'service_account'
)
ON CONFLICT (user_id) DO NOTHING;

INSERT INTO authentication_factors (
    user_id,
    factor_type,
    secret_reference,
    verified,
    enabled
)
SELECT
    user_id,
    'TOTP',
    'VAULT_REFERENCE_' || username,
    TRUE,
    TRUE
FROM users
WHERE username IN (
    'secure_user',
    'security_admin'
)
AND NOT EXISTS (
    SELECT 1
    FROM authentication_factors f
    WHERE f.user_id = users.user_id
      AND f.factor_type = 'TOTP'
);

INSERT INTO authentication_factors (
    user_id,
    factor_type,
    secret_reference,
    verified,
    enabled
)
SELECT
    user_id,
    'CLIENT_CERTIFICATE',
    'CERTIFICATE_REFERENCE_SERVICE_ACCOUNT',
    TRUE,
    TRUE
FROM users
WHERE username = 'service_account'
AND NOT EXISTS (
    SELECT 1
    FROM authentication_factors f
    WHERE f.user_id = users.user_id
      AND f.factor_type = 'CLIENT_CERTIFICATE'
);

-- ============================================================
-- CERTIFICATE SAMPLE DATA
-- ============================================================

INSERT INTO certificates (
    subject,
    issuer,
    serial_number,
    fingerprint_sha256,
    not_before,
    not_after,
    status
)
VALUES (
    'CN=api.example.org',
    'CN=Enterprise Root CA',
    'CERT-10001',
    repeat('a', 64),
    now() - interval '30 days',
    now() + interval '365 days',
    'VALID'
)
ON CONFLICT (serial_number) DO NOTHING;

-- ============================================================
-- SAMPLE TLS CONNECTIONS
-- ============================================================

INSERT INTO tls_connections (
    user_id,
    certificate_id,
    protocol,
    cipher_suite,
    hostname,
    hostname_verified,
    certificate_verified,
    peer_authenticated,
    forward_secrecy,
    status
)
SELECT
    u.user_id,
    c.certificate_id,
    'TLS_1_3',
    'TLS_AES_256_GCM_SHA384',
    'api.example.org',
    TRUE,
    TRUE,
    TRUE,
    TRUE,
    'PENDING'
FROM users u
CROSS JOIN certificates c
WHERE u.username = 'service_account'
  AND c.serial_number = 'CERT-10001'
  AND NOT EXISTS (
      SELECT 1
      FROM tls_connections t
      WHERE t.user_id = u.user_id
        AND t.certificate_id = c.certificate_id
  );

-- ============================================================
-- AUTHENTICATION EVENT SAMPLES
-- ============================================================

INSERT INTO authentication_attempts (
    user_id,
    attempted_username,
    source_ip,
    outcome,
    failure_reason
)
SELECT
    user_id,
    username,
    '192.0.2.10',
    'SUCCESS',
    NULL
FROM users
WHERE username = 'secure_user';

INSERT INTO authentication_attempts (
    user_id,
    attempted_username,
    source_ip,
    outcome,
    failure_reason
)
SELECT
    user_id,
    username,
    '192.0.2.20',
    'FAILURE',
    'Invalid password'
FROM users
WHERE username = 'secure_user';

INSERT INTO authentication_attempts (
    attempted_username,
    source_ip,
    outcome,
    failure_reason
)
VALUES (
    'unknown_user',
    '192.0.2.30',
    'FAILURE',
    'Unknown identity'
);

-- ============================================================
-- SAMPLE SESSION
-- ============================================================

INSERT INTO sessions (
    user_id,
    token_hash,
    status,
    expires_at
)
SELECT
    user_id,
    encode(
        digest('DEMO_SESSION_TOKEN_1001', 'sha256'),
        'hex'
    ),
    'ACTIVE',
    now() + interval '30 minutes'
FROM users
WHERE username = 'secure_user'
ON CONFLICT (token_hash) DO NOTHING;

-- ============================================================
-- SAMPLE COMMUNICATION MESSAGE
-- ============================================================

INSERT INTO communication_messages (
    sender_id,
    receiver_id,
    nonce,
    payload_digest,
    authentication_tag,
    status
)
SELECT
    sender.user_id,
    receiver.user_id,
    'NONCE-TRANSACTION-1001',
    encode(
        digest('account_status:active', 'sha256'),
        'hex'
    ),
    'DEMONSTRATION_HMAC_REFERENCE',
    'RECEIVED'
FROM users sender
CROSS JOIN users receiver
WHERE sender.username = 'service_account'
  AND receiver.username = 'secure_user'
ON CONFLICT (sender_id, nonce) DO NOTHING;

-- ============================================================
-- SAMPLE AUDIT EVENTS
-- ============================================================

INSERT INTO security_audit (
    user_id,
    event_type,
    outcome,
    source_ip,
    details
)
SELECT
    user_id,
    'ACCOUNT_CREATED',
    'SUCCESS',
    '192.0.2.10',
    jsonb_build_object(
        'account', username,
        'source', 'initialization'
    )
FROM users
WHERE username IN (
    'secure_user',
    'security_admin',
    'service_account'
);

COMMIT;

-- ============================================================
-- RETRIEVAL QUERIES
-- ============================================================

SELECT
    user_id,
    username,
    status,
    failed_attempts,
    created_at
FROM users
ORDER BY username;

SELECT
    u.username,
    r.role_name,
    p.permission_name
FROM users u
JOIN user_roles ur ON ur.user_id = u.user_id
JOIN roles r ON r.role_id = ur.role_id
JOIN role_permissions rp ON rp.role_id = r.role_id
JOIN permissions p ON p.permission_id = rp.permission_id
ORDER BY u.username, p.permission_name;

-- ============================================================
-- VALIDATION QUERIES
-- ============================================================

-- Accounts without an enabled MFA factor.
SELECT
    u.username
FROM users u
WHERE u.status = 'ACTIVE'
AND NOT EXISTS (
    SELECT 1
    FROM authentication_factors f
    WHERE f.user_id = u.user_id
      AND f.enabled = TRUE
      AND f.verified = TRUE
      AND f.factor_type IN (
          'TOTP',
          'HARDWARE_KEY',
          'CLIENT_CERTIFICATE'
      )
);

-- Expired or revoked certificates.
SELECT
    subject,
    serial_number,
    status,
    not_after
FROM certificates
WHERE status <> 'VALID'
   OR not_after <= now();

-- Sessions requiring expiration.
SELECT
    session_id,
    user_id,
    expires_at
FROM sessions
WHERE status = 'ACTIVE'
  AND expires_at <= now();

-- TLS connections that fail security requirements.
SELECT
    connection_id,
    protocol,
    hostname,
    status
FROM tls_connections
WHERE protocol NOT IN ('TLS_1_2', 'TLS_1_3')
   OR NOT hostname_verified
   OR NOT certificate_verified
   OR NOT peer_authenticated
   OR NOT forward_secrecy;

-- ============================================================
-- WORKFLOW PROCESSING
-- ============================================================

-- Process a successful authentication attempt.
SELECT record_authentication_attempt(
    'secure_user',
    '192.0.2.40',
    TRUE
);

-- Process a failed authentication attempt.
SELECT record_authentication_attempt(
    'secure_user',
    '192.0.2.41',
    FALSE
);

-- Validate the demonstration session.
SELECT validate_session(session_id)
FROM sessions
WHERE token_hash = encode(
    digest('DEMO_SESSION_TOKEN_1001', 'sha256'),
    'hex'
);

-- Evaluate application permission.
SELECT authorize_user(
    user_id,
    'profile:read'
)
FROM users
WHERE username = 'secure_user';

-- Reject administrative access for the ordinary user.
SELECT authorize_user(
    user_id,
    'user:disable'
)
FROM users
WHERE username = 'secure_user';

-- Evaluate TLS certificate and connection requirements.
SELECT validate_tls_connection(connection_id)
FROM tls_connections
WHERE hostname = 'api.example.org';

-- Verify the sample communication message.
-- This argument represents the result returned by an external
-- cryptographic verification service.
SELECT mark_message_verified(
    message_id,
    TRUE
)
FROM communication_messages
WHERE nonce = 'NONCE-TRANSACTION-1001';

-- ============================================================
-- AGGREGATION AND REPORTING
-- ============================================================

SELECT *
FROM authentication_security_report
ORDER BY failed_attempts_recorded DESC;

-- Authentication outcome distribution.
SELECT
    outcome,
    count(*) AS event_count
FROM authentication_attempts
GROUP BY outcome
ORDER BY event_count DESC;

-- Authentication activity by source address.
SELECT
    source_ip,
    count(*) AS total_attempts,
    count(*) FILTER (
        WHERE outcome = 'FAILURE'
    ) AS failures,
    count(*) FILTER (
        WHERE outcome = 'RATE_LIMITED'
    ) AS rate_limited
FROM authentication_attempts
GROUP BY source_ip
ORDER BY failures DESC;

-- Session state distribution.
SELECT
    status,
    count(*) AS session_count
FROM sessions
GROUP BY status;

-- Communication verification distribution.
SELECT
    status,
    count(*) AS message_count
FROM communication_messages
GROUP BY status;

-- ============================================================
-- COMMON TABLE EXPRESSION: RISK IDENTIFICATION
-- ============================================================

WITH recent_activity AS (
    SELECT
        source_ip,
        count(*) AS attempts,
        count(*) FILTER (
            WHERE outcome IN ('FAILURE', 'RATE_LIMITED')
        ) AS suspicious_attempts
    FROM authentication_attempts
    WHERE attempted_at > now() - interval '1 hour'
    GROUP BY source_ip
)
SELECT
    source_ip,
    attempts,
    suspicious_attempts,
    CASE
        WHEN suspicious_attempts >= 5 THEN 'HIGH'
        WHEN suspicious_attempts >= 2 THEN 'MEDIUM'
        ELSE 'LOW'
    END AS risk_level
FROM recent_activity
ORDER BY suspicious_attempts DESC;

-- ============================================================
-- SESSION MAINTENANCE TRANSACTION
-- ============================================================

BEGIN;

CALL expire_sessions();

COMMIT;

-- ============================================================
-- AUDIT RETRIEVAL
-- ============================================================

SELECT
    audit_id,
    user_id,
    event_type,
    outcome,
    source_ip,
    details,
    created_at
FROM security_audit
ORDER BY created_at DESC
LIMIT 100;

-- ============================================================
-- OPERATIONAL SECURITY NOTES
-- ============================================================

/*
1. Password hashes must be generated by the application using
   Argon2id, scrypt, or appropriately configured PBKDF2.

2. PostgreSQL must not receive plaintext passwords.

3. The password credential sample records are illustrative and
   cannot authenticate users.

4. TOTP secrets must be encrypted in a secrets-management system.
   secret_reference identifies their external storage location.

5. TLS certificate verification must include chain validation,
   hostname verification, expiration checks, and revocation policy.

6. TLS encryption must be configured on actual database and
   application network connections, not merely represented by
   rows in tls_connections.

7. Message authentication tags must be cryptographically verified
   before mark_message_verified is called.

8. The communication_messages unique constraint prevents reuse
   of a nonce for the same non-null sender identity.

9. Production deployments must use distributed rate limiting,
   key rotation, retention controls, database least privilege,
   backup encryption, and protected audit storage.

10. Authentication and session validation functions must be
    executed through appropriately restricted database roles.

11. SQL functions do not replace application authorization or
    cryptographic verification.

12. The sample risk thresholds are demonstration values and
    require operational calibration.
*/
