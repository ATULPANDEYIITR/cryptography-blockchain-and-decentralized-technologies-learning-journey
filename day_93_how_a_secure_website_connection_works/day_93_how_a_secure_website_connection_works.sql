-- ============================================================
-- SECURE WEBSITE CONNECTION MANAGEMENT
-- PostgreSQL 15+
--
-- Models:
-- DNS resolution, TCP connections, TLS sessions, certificates,
-- certificate authorities, cipher suites, security policies,
-- handshake events, HTTP exchanges and security failures.
--
-- Cryptographic operations are performed by TLS implementations,
-- not by this database. This schema stores verified metadata.
-- ============================================================

BEGIN;

CREATE SCHEMA IF NOT EXISTS secure_web;

SET search_path TO secure_web, public;

-- ------------------------------------------------------------
-- ENUMERATED DOMAIN TYPES
-- ------------------------------------------------------------

CREATE TYPE connection_state AS ENUM (
    'created',
    'dns_resolved',
    'tcp_connected',
    'tls_negotiating',
    'certificate_verified',
    'established',
    'failed',
    'closed'
);

CREATE TYPE tls_version AS ENUM (
    'TLSv1.2',
    'TLSv1.3'
);

CREATE TYPE event_type AS ENUM (
    'DNS_LOOKUP',
    'TCP_CONNECT',
    'CLIENT_HELLO',
    'SERVER_HELLO',
    'CERTIFICATE_RECEIVED',
    'CERTIFICATE_VALIDATION',
    'KEY_EXCHANGE',
    'FINISHED',
    'HTTP_REQUEST',
    'HTTP_RESPONSE',
    'CONNECTION_FAILURE',
    'CONNECTION_CLOSED'
);

CREATE TYPE failure_category AS ENUM (
    'DNS_FAILURE',
    'TCP_FAILURE',
    'TLS_VERSION_FAILURE',
    'CIPHER_FAILURE',
    'UNTRUSTED_CERTIFICATE',
    'EXPIRED_CERTIFICATE',
    'HOSTNAME_MISMATCH',
    'REVOKED_CERTIFICATE',
    'HANDSHAKE_FAILURE',
    'POLICY_VIOLATION',
    'NETWORK_TIMEOUT'
);

CREATE TYPE certificate_status AS ENUM (
    'valid',
    'expired',
    'not_yet_valid',
    'revoked',
    'untrusted'
);

-- ------------------------------------------------------------
-- REPOSITORY OF CERTIFICATE AUTHORITIES
-- ------------------------------------------------------------

CREATE TABLE certificate_authorities (
    ca_id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    common_name VARCHAR(255) NOT NULL UNIQUE,
    fingerprint_sha256 CHAR(64) NOT NULL UNIQUE,
    trusted BOOLEAN NOT NULL DEFAULT FALSE,
    root_authority BOOLEAN NOT NULL DEFAULT FALSE,
    valid_from TIMESTAMPTZ NOT NULL,
    valid_until TIMESTAMPTZ NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),

    CHECK (valid_until > valid_from),
    CHECK (fingerprint_sha256 ~ '^[0-9a-fA-F]{64}$')
);

CREATE INDEX idx_trusted_authorities
ON certificate_authorities (trusted, valid_until);

-- ------------------------------------------------------------
-- SERVER CERTIFICATES
-- ------------------------------------------------------------

CREATE TABLE certificates (
    certificate_id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    ca_id BIGINT REFERENCES certificate_authorities(ca_id),
    subject VARCHAR(500) NOT NULL,
    common_name VARCHAR(255) NOT NULL,
    serial_number VARCHAR(100) NOT NULL UNIQUE,
    fingerprint_sha256 CHAR(64) NOT NULL UNIQUE,
    hostname VARCHAR(253) NOT NULL,
    valid_from TIMESTAMPTZ NOT NULL,
    valid_until TIMESTAMPTZ NOT NULL,
    status certificate_status NOT NULL DEFAULT 'valid',
    digital_signature_allowed BOOLEAN NOT NULL DEFAULT TRUE,
    server_authentication_allowed BOOLEAN NOT NULL DEFAULT TRUE,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),

    CHECK (valid_until > valid_from),
    CHECK (fingerprint_sha256 ~ '^[0-9a-fA-F]{64}$'),
    CHECK (hostname <> '')
);

CREATE INDEX idx_certificate_hostname
ON certificates (hostname);

CREATE INDEX idx_certificate_validity
ON certificates (status, valid_until);

CREATE TABLE certificate_sans (
    certificate_id BIGINT NOT NULL
        REFERENCES certificates(certificate_id) ON DELETE CASCADE,
    dns_name VARCHAR(253) NOT NULL,
    PRIMARY KEY (certificate_id, dns_name)
);

-- ------------------------------------------------------------
-- TLS CIPHER SUITES
-- ------------------------------------------------------------

CREATE TABLE cipher_suites (
    cipher_id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    cipher_name VARCHAR(150) NOT NULL UNIQUE,
    tls_protocol tls_version NOT NULL,
    authenticated_encryption BOOLEAN NOT NULL,
    forward_secrecy BOOLEAN NOT NULL,
    enabled BOOLEAN NOT NULL DEFAULT TRUE
);

CREATE INDEX idx_enabled_cipher_suites
ON cipher_suites (tls_protocol, enabled);

-- ------------------------------------------------------------
-- SECURITY POLICIES
-- ------------------------------------------------------------

CREATE TABLE security_policies (
    policy_id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    policy_name VARCHAR(150) NOT NULL UNIQUE,
    minimum_tls tls_version NOT NULL DEFAULT 'TLSv1.2',
    require_trusted_certificate BOOLEAN NOT NULL DEFAULT TRUE,
    require_hostname_match BOOLEAN NOT NULL DEFAULT TRUE,
    require_server_authentication BOOLEAN NOT NULL DEFAULT TRUE,
    require_forward_secrecy BOOLEAN NOT NULL DEFAULT TRUE,
    maximum_session_seconds INTEGER NOT NULL DEFAULT 3600,
    enabled BOOLEAN NOT NULL DEFAULT TRUE,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),

    CHECK (maximum_session_seconds BETWEEN 60 AND 86400)
);

CREATE TABLE policy_cipher_suites (
    policy_id BIGINT NOT NULL
        REFERENCES security_policies(policy_id) ON DELETE CASCADE,
    cipher_id BIGINT NOT NULL
        REFERENCES cipher_suites(cipher_id),
    PRIMARY KEY (policy_id, cipher_id)
);

-- ------------------------------------------------------------
-- WEBSITE CONNECTIONS
-- ------------------------------------------------------------

CREATE TABLE website_connections (
    connection_id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    hostname VARCHAR(253) NOT NULL,
    port INTEGER NOT NULL DEFAULT 443,
    resolved_ip INET,
    dns_resolved_at TIMESTAMPTZ,
    tcp_connected_at TIMESTAMPTZ,
    state connection_state NOT NULL DEFAULT 'created',
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    closed_at TIMESTAMPTZ,

    CHECK (port BETWEEN 1 AND 65535),
    CHECK (hostname <> ''),
    CHECK (
        closed_at IS NULL OR closed_at >= created_at
    )
);

CREATE INDEX idx_connections_hostname_time
ON website_connections (hostname, created_at DESC);

CREATE INDEX idx_connections_state_time
ON website_connections (state, created_at DESC);

-- ------------------------------------------------------------
-- TLS SESSIONS
-- ------------------------------------------------------------

CREATE TABLE tls_sessions (
    session_id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    connection_id BIGINT NOT NULL UNIQUE
        REFERENCES website_connections(connection_id),
    policy_id BIGINT NOT NULL
        REFERENCES security_policies(policy_id),
    certificate_id BIGINT
        REFERENCES certificates(certificate_id),
    cipher_id BIGINT
        REFERENCES cipher_suites(cipher_id),
    negotiated_version tls_version,
    session_state connection_state NOT NULL DEFAULT 'created',
    started_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    established_at TIMESTAMPTZ,
    ended_at TIMESTAMPTZ,
    failure failure_category,
    failure_message TEXT,

    CHECK (
        established_at IS NULL OR established_at >= started_at
    ),
    CHECK (
        ended_at IS NULL OR ended_at >= started_at
    ),
    CHECK (
        session_state <> 'established'
        OR (
            established_at IS NOT NULL
            AND certificate_id IS NOT NULL
            AND cipher_id IS NOT NULL
            AND negotiated_version IS NOT NULL
            AND failure IS NULL
        )
    ),
    CHECK (
        failure IS NULL OR session_state = 'failed'
    )
);

CREATE INDEX idx_tls_sessions_state
ON tls_sessions (session_state, started_at DESC);

CREATE INDEX idx_tls_sessions_failure
ON tls_sessions (failure, started_at DESC)
WHERE failure IS NOT NULL;

-- ------------------------------------------------------------
-- HANDSHAKE EVENTS
-- ------------------------------------------------------------

CREATE TABLE handshake_events (
    event_id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    session_id BIGINT NOT NULL
        REFERENCES tls_sessions(session_id) ON DELETE CASCADE,
    event event_type NOT NULL,
    event_time TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    description TEXT NOT NULL,
    duration_ms NUMERIC(12,3),
    success BOOLEAN NOT NULL,

    CHECK (duration_ms IS NULL OR duration_ms >= 0)
);

CREATE INDEX idx_handshake_session_time
ON handshake_events (session_id, event_time);

CREATE INDEX idx_handshake_failure_events
ON handshake_events (event_time)
WHERE success = FALSE;

-- ------------------------------------------------------------
-- HTTP EXCHANGES
-- ------------------------------------------------------------

CREATE TABLE http_exchanges (
    exchange_id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    session_id BIGINT NOT NULL
        REFERENCES tls_sessions(session_id),
    request_method VARCHAR(10) NOT NULL,
    request_path VARCHAR(2048) NOT NULL,
    response_status INTEGER,
    response_bytes BIGINT,
    request_time TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    response_time TIMESTAMPTZ,

    CHECK (request_method IN (
        'GET', 'POST', 'PUT', 'PATCH', 'DELETE', 'HEAD', 'OPTIONS'
    )),
    CHECK (request_path LIKE '/%'),
    CHECK (response_status IS NULL OR response_status BETWEEN 100 AND 599),
    CHECK (response_bytes IS NULL OR response_bytes >= 0),
    CHECK (
        response_time IS NULL OR response_time >= request_time
    )
);

CREATE INDEX idx_http_exchanges_session
ON http_exchanges (session_id, request_time DESC);

-- ------------------------------------------------------------
-- SECURITY AUDIT LOG
-- ------------------------------------------------------------

CREATE TABLE security_audit_log (
    audit_id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    session_id BIGINT REFERENCES tls_sessions(session_id),
    category VARCHAR(100) NOT NULL,
    severity VARCHAR(20) NOT NULL,
    description TEXT NOT NULL,
    logged_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),

    CHECK (severity IN ('INFO', 'WARNING', 'CRITICAL'))
);

CREATE INDEX idx_audit_severity_time
ON security_audit_log (severity, logged_at DESC);

-- ------------------------------------------------------------
-- SAMPLE DATA
-- ------------------------------------------------------------

INSERT INTO certificate_authorities (
    common_name,
    fingerprint_sha256,
    trusted,
    root_authority,
    valid_from,
    valid_until
)
VALUES
(
    'Example Root CA',
    repeat('a', 64),
    TRUE,
    TRUE,
    '2024-01-01 UTC',
    '2035-01-01 UTC'
),
(
    'Untrusted Test CA',
    repeat('b', 64),
    FALSE,
    TRUE,
    '2024-01-01 UTC',
    '2030-01-01 UTC'
);

INSERT INTO certificates (
    ca_id,
    subject,
    common_name,
    serial_number,
    fingerprint_sha256,
    hostname,
    valid_from,
    valid_until,
    status,
    digital_signature_allowed,
    server_authentication_allowed
)
VALUES
(
    1,
    'CN=www.example.com',
    'www.example.com',
    'CERT-001',
    repeat('1', 64),
    'www.example.com',
    NOW() - INTERVAL '30 days',
    NOW() + INTERVAL '300 days',
    'valid',
    TRUE,
    TRUE
),
(
    1,
    'CN=expired.example.com',
    'expired.example.com',
    'CERT-002',
    repeat('2', 64),
    'expired.example.com',
    NOW() - INTERVAL '500 days',
    NOW() - INTERVAL '100 days',
    'expired',
    TRUE,
    TRUE
),
(
    2,
    'CN=untrusted.example.com',
    'untrusted.example.com',
    'CERT-003',
    repeat('3', 64),
    'untrusted.example.com',
    NOW() - INTERVAL '10 days',
    NOW() + INTERVAL '200 days',
    'untrusted',
    TRUE,
    TRUE
);

INSERT INTO certificate_sans (certificate_id, dns_name)
VALUES
(1, 'www.example.com'),
(1, '*.example.org'),
(2, 'expired.example.com'),
(3, 'untrusted.example.com');

INSERT INTO cipher_suites (
    cipher_name,
    tls_protocol,
    authenticated_encryption,
    forward_secrecy,
    enabled
)
VALUES
(
    'TLS_AES_128_GCM_SHA256',
    'TLSv1.3',
    TRUE,
    TRUE,
    TRUE
),
(
    'TLS_AES_256_GCM_SHA384',
    'TLSv1.3',
    TRUE,
    TRUE,
    TRUE
),
(
    'TLS_CHACHA20_POLY1305_SHA256',
    'TLSv1.3',
    TRUE,
    TRUE,
    TRUE
),
(
    'TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384',
    'TLSv1.2',
    TRUE,
    TRUE,
    TRUE
),
(
    'TLS_RSA_WITH_AES_128_CBC_SHA',
    'TLSv1.2',
    FALSE,
    FALSE,
    FALSE
);

INSERT INTO security_policies (
    policy_name,
    minimum_tls,
    require_trusted_certificate,
    require_hostname_match,
    require_server_authentication,
    require_forward_secrecy,
    maximum_session_seconds
)
VALUES
(
    'Enterprise HTTPS Policy',
    'TLSv1.2',
    TRUE,
    TRUE,
    TRUE,
    TRUE,
    3600
),
(
    'Strict TLS 1.3 Policy',
    'TLSv1.3',
    TRUE,
    TRUE,
    TRUE,
    TRUE,
    1800
);

INSERT INTO policy_cipher_suites (policy_id, cipher_id)
SELECT 1, cipher_id
FROM cipher_suites
WHERE enabled = TRUE
  AND authenticated_encryption = TRUE
  AND forward_secrecy = TRUE;

INSERT INTO policy_cipher_suites (policy_id, cipher_id)
SELECT 2, cipher_id
FROM cipher_suites
WHERE tls_protocol = 'TLSv1.3'
  AND enabled = TRUE
  AND authenticated_encryption = TRUE;

INSERT INTO website_connections (
    hostname,
    port,
    resolved_ip,
    dns_resolved_at,
    tcp_connected_at,
    state
)
VALUES
(
    'www.example.com',
    443,
    '93.184.216.34',
    NOW() - INTERVAL '10 minutes',
    NOW() - INTERVAL '9 minutes',
    'established'
),
(
    'expired.example.com',
    443,
    '192.0.2.20',
    NOW() - INTERVAL '8 minutes',
    NOW() - INTERVAL '7 minutes',
    'failed'
),
(
    'untrusted.example.com',
    443,
    '192.0.2.30',
    NOW() - INTERVAL '6 minutes',
    NOW() - INTERVAL '5 minutes',
    'failed'
);

INSERT INTO tls_sessions (
    connection_id,
    policy_id,
    certificate_id,
    cipher_id,
    negotiated_version,
    session_state,
    started_at,
    established_at
)
VALUES
(
    1,
    1,
    1,
    2,
    'TLSv1.3',
    'established',
    NOW() - INTERVAL '10 minutes',
    NOW() - INTERVAL '9 minutes'
);

INSERT INTO tls_sessions (
    connection_id,
    policy_id,
    certificate_id,
    negotiated_version,
    session_state,
    failure,
    failure_message
)
VALUES
(
    2,
    1,
    2,
    'TLSv1.3',
    'failed',
    'EXPIRED_CERTIFICATE',
    'Server certificate expired.'
),
(
    3,
    1,
    3,
    'TLSv1.3',
    'failed',
    'UNTRUSTED_CERTIFICATE',
    'Certificate issuer is not trusted.'
);

INSERT INTO handshake_events (
    session_id,
    event,
    description,
    duration_ms,
    success
)
VALUES
(1, 'DNS_LOOKUP', 'Hostname resolved.', 12.2, TRUE),
(1, 'TCP_CONNECT', 'TCP connection established.', 21.5, TRUE),
(1, 'CLIENT_HELLO', 'TLS ClientHello transmitted.', 1.1, TRUE),
(1, 'SERVER_HELLO', 'TLS 1.3 negotiated.', 2.3, TRUE),
(1, 'CERTIFICATE_RECEIVED', 'Server certificate received.', 1.4, TRUE),
(1, 'CERTIFICATE_VALIDATION', 'Certificate validation successful.', 3.1, TRUE),
(1, 'KEY_EXCHANGE', 'Ephemeral key exchange completed.', 2.5, TRUE),
(1, 'FINISHED', 'Handshake completed.', 1.2, TRUE),
(2, 'CERTIFICATE_VALIDATION', 'Expired certificate rejected.', 2.1, FALSE),
(3, 'CERTIFICATE_VALIDATION', 'Untrusted certificate rejected.', 2.0, FALSE);

INSERT INTO http_exchanges (
    session_id,
    request_method,
    request_path,
    response_status,
    response_bytes,
    request_time,
    response_time
)
VALUES
(
    1,
    'GET',
    '/',
    200,
    18432,
    NOW() - INTERVAL '8 minutes',
    NOW() - INTERVAL '7 minutes'
),
(
    1,
    'GET',
    '/health',
    200,
    64,
    NOW() - INTERVAL '6 minutes',
    NOW() - INTERVAL '5 minutes'
);

INSERT INTO security_audit_log (
    session_id,
    category,
    severity,
    description
)
VALUES
(1, 'TLS_HANDSHAKE', 'INFO', 'Secure connection established.'),
(2, 'CERTIFICATE', 'CRITICAL', 'Expired certificate rejected.'),
(3, 'CERTIFICATE', 'CRITICAL', 'Untrusted certificate rejected.');

-- ------------------------------------------------------------
-- CERTIFICATE VALIDATION FUNCTION
-- ------------------------------------------------------------

CREATE OR REPLACE FUNCTION validate_server_certificate(
    p_certificate_id BIGINT,
    p_hostname VARCHAR
)
RETURNS TABLE (
    is_valid BOOLEAN,
    validation_message TEXT
)
LANGUAGE plpgsql
STABLE
AS $$
DECLARE
    cert RECORD;
    authority_trusted BOOLEAN;
    hostname_matches BOOLEAN;
BEGIN
    SELECT c.*, ca.trusted AS ca_trusted
    INTO cert
    FROM certificates c
    LEFT JOIN certificate_authorities ca
        ON ca.ca_id = c.ca_id
    WHERE c.certificate_id = p_certificate_id;

    IF NOT FOUND THEN
        RETURN QUERY SELECT FALSE, 'Certificate does not exist'::TEXT;
        RETURN;
    END IF;

    IF cert.ca_trusted IS DISTINCT FROM TRUE THEN
        RETURN QUERY SELECT FALSE, 'Certificate authority is not trusted'::TEXT;
        RETURN;
    END IF;

    IF cert.status <> 'valid' THEN
        RETURN QUERY SELECT FALSE, 'Certificate status is not valid'::TEXT;
        RETURN;
    END IF;

    IF NOW() < cert.valid_from OR NOW() > cert.valid_until THEN
        RETURN QUERY SELECT FALSE, 'Certificate is outside its validity period'::TEXT;
        RETURN;
    END IF;

    IF NOT cert.digital_signature_allowed
       OR NOT cert.server_authentication_allowed THEN
        RETURN QUERY SELECT FALSE, 'Certificate key usage is invalid'::TEXT;
        RETURN;
    END IF;

    SELECT EXISTS (
        SELECT 1
        FROM certificate_sans san
        WHERE san.certificate_id = p_certificate_id
          AND (
              LOWER(san.dns_name) = LOWER(p_hostname)
              OR (
                  san.dns_name LIKE '*.%'
                  AND LOWER(p_hostname) LIKE LOWER(
                      SUBSTRING(san.dns_name FROM 2)
                  )
                  AND ARRAY_LENGTH(
                      STRING_TO_ARRAY(p_hostname, '.'),
                      1
                  ) = ARRAY_LENGTH(
                      STRING_TO_ARRAY(san.dns_name, '.'),
                      1
                  )
              )
          )
    )
    INTO hostname_matches;

    IF NOT hostname_matches THEN
        RETURN QUERY SELECT FALSE, 'Hostname verification failed'::TEXT;
        RETURN;
    END IF;

    RETURN QUERY SELECT TRUE, 'Certificate validation passed'::TEXT;
END;
$$;

-- ------------------------------------------------------------
-- CONNECTION ELIGIBILITY FUNCTION
-- ------------------------------------------------------------

CREATE OR REPLACE FUNCTION evaluate_tls_session(
    p_session_id BIGINT
)
RETURNS TABLE (
    eligible BOOLEAN,
    evaluation_result TEXT
)
LANGUAGE plpgsql
STABLE
AS $$
DECLARE
    session_data RECORD;
    policy_data RECORD;
    cipher_data RECORD;
    cert_result RECORD;
BEGIN
    SELECT ts.*, wc.hostname
    INTO session_data
    FROM tls_sessions ts
    JOIN website_connections wc
        ON wc.connection_id = ts.connection_id
    WHERE ts.session_id = p_session_id;

    IF NOT FOUND THEN
        RETURN QUERY SELECT FALSE, 'Session not found'::TEXT;
        RETURN;
    END IF;

    IF session_data.session_state <> 'established' THEN
        RETURN QUERY SELECT FALSE, 'Session is not established'::TEXT;
        RETURN;
    END IF;

    SELECT *
    INTO policy_data
    FROM security_policies
    WHERE policy_id = session_data.policy_id
      AND enabled = TRUE;

    IF NOT FOUND THEN
        RETURN QUERY SELECT FALSE, 'Policy unavailable or disabled'::TEXT;
        RETURN;
    END IF;

    IF session_data.negotiated_version::TEXT < policy_data.minimum_tls::TEXT
       AND policy_data.minimum_tls = 'TLSv1.3' THEN
        RETURN QUERY SELECT FALSE, 'TLS version violates policy'::TEXT;
        RETURN;
    END IF;

    SELECT cs.*
    INTO cipher_data
    FROM cipher_suites cs
    JOIN policy_cipher_suites pcs
        ON pcs.cipher_id = cs.cipher_id
    WHERE pcs.policy_id = session_data.policy_id
      AND cs.cipher_id = session_data.cipher_id
      AND cs.enabled = TRUE
      AND cs.authenticated_encryption = TRUE
      AND (
          NOT policy_data.require_forward_secrecy
          OR cs.forward_secrecy
      );

    IF NOT FOUND THEN
        RETURN QUERY SELECT FALSE, 'Cipher suite violates policy'::TEXT;
        RETURN;
    END IF;

    SELECT *
    INTO cert_result
    FROM validate_server_certificate(
        session_data.certificate_id,
        session_data.hostname
    );

    IF NOT cert_result.is_valid THEN
        RETURN QUERY SELECT FALSE, cert_result.validation_message;
        RETURN;
    END IF;

    RETURN QUERY SELECT TRUE, 'Connection meets security policy'::TEXT;
END;
$$;

-- ------------------------------------------------------------
-- STATE TRANSITION ENFORCEMENT
-- ------------------------------------------------------------

CREATE OR REPLACE FUNCTION enforce_session_state_transition()
RETURNS TRIGGER
LANGUAGE plpgsql
AS $$
BEGIN
    IF OLD.session_state IN ('established', 'failed', 'closed')
       AND NEW.session_state <> OLD.session_state
       AND NOT (
           OLD.session_state = 'established'
           AND NEW.session_state = 'closed'
       ) THEN
        RAISE EXCEPTION
            'Invalid terminal session transition: % to %',
            OLD.session_state,
            NEW.session_state;
    END IF;

    IF NEW.session_state = 'established' THEN
        IF NEW.certificate_id IS NULL
           OR NEW.cipher_id IS NULL
           OR NEW.negotiated_version IS NULL
           OR NEW.established_at IS NULL
           OR NEW.failure IS NOT NULL THEN
            RAISE EXCEPTION
                'Established sessions require verified TLS metadata';
        END IF;
    END IF;

    IF NEW.session_state = 'failed' AND NEW.failure IS NULL THEN
        RAISE EXCEPTION
            'Failed sessions must specify a failure category';
    END IF;

    RETURN NEW;
END;
$$;

CREATE TRIGGER trg_session_state_transition
BEFORE UPDATE ON tls_sessions
FOR EACH ROW
EXECUTE FUNCTION enforce_session_state_transition();

-- ------------------------------------------------------------
-- HTTP REQUEST SECURITY ENFORCEMENT
-- ------------------------------------------------------------

CREATE OR REPLACE FUNCTION enforce_secure_http_session()
RETURNS TRIGGER
LANGUAGE plpgsql
AS $$
DECLARE
    current_state connection_state;
BEGIN
    SELECT session_state
    INTO current_state
    FROM tls_sessions
    WHERE session_id = NEW.session_id
    FOR SHARE;

    IF current_state IS DISTINCT FROM 'established' THEN
        RAISE EXCEPTION
            'HTTP exchange requires an established TLS session';
    END IF;

    RETURN NEW;
END;
$$;

CREATE TRIGGER trg_http_secure_session
BEFORE INSERT ON http_exchanges
FOR EACH ROW
EXECUTE FUNCTION enforce_secure_http_session();

-- ------------------------------------------------------------
-- AUDIT VIEW
-- ------------------------------------------------------------

CREATE OR REPLACE VIEW connection_security_report AS
SELECT
    wc.connection_id,
    wc.hostname,
    wc.state AS connection_state,
    ts.session_id,
    ts.session_state,
    ts.negotiated_version,
    cs.cipher_name,
    cert.common_name,
    cert.status AS certificate_status,
    ts.failure,
    ts.started_at,
    ts.established_at
FROM website_connections wc
LEFT JOIN tls_sessions ts
    ON ts.connection_id = wc.connection_id
LEFT JOIN cipher_suites cs
    ON cs.cipher_id = ts.cipher_id
LEFT JOIN certificates cert
    ON cert.certificate_id = ts.certificate_id;

-- ------------------------------------------------------------
-- AGGREGATION AND REPORTING VIEW
-- ------------------------------------------------------------

CREATE OR REPLACE VIEW tls_security_metrics AS
SELECT
    COUNT(*) AS total_sessions,
    COUNT(*) FILTER (
        WHERE session_state = 'established'
    ) AS successful_sessions,
    COUNT(*) FILTER (
        WHERE session_state = 'failed'
    ) AS failed_sessions,
    COUNT(*) FILTER (
        WHERE failure = 'EXPIRED_CERTIFICATE'
    ) AS expired_certificate_failures,
    COUNT(*) FILTER (
        WHERE failure = 'UNTRUSTED_CERTIFICATE'
    ) AS untrusted_certificate_failures
FROM tls_sessions;

-- ------------------------------------------------------------
-- PROCEDURE: CLOSE A SECURE SESSION
-- ------------------------------------------------------------

CREATE OR REPLACE PROCEDURE close_tls_session(
    p_session_id BIGINT
)
LANGUAGE plpgsql
AS $$
BEGIN
    UPDATE tls_sessions
    SET session_state = 'closed',
        ended_at = NOW()
    WHERE session_id = p_session_id
      AND session_state = 'established';

    IF NOT FOUND THEN
        RAISE EXCEPTION
            'Session % cannot be closed because it is not established',
            p_session_id;
    END IF;

    UPDATE website_connections wc
    SET state = 'closed',
        closed_at = NOW()
    FROM tls_sessions ts
    WHERE ts.session_id = p_session_id
      AND wc.connection_id = ts.connection_id;

    INSERT INTO security_audit_log (
        session_id,
        category,
        severity,
        description
    )
    VALUES (
        p_session_id,
        'SESSION_MANAGEMENT',
        'INFO',
        'TLS session closed.'
    );
END;
$$;

-- ------------------------------------------------------------
-- TRANSACTIONAL WORKFLOW EXAMPLE
-- ------------------------------------------------------------

SAVEPOINT before_session_processing;

-- Evaluate existing sessions without changing their state.
SELECT
    session_id,
    eligible,
    evaluation_result
FROM tls_sessions ts
CROSS JOIN LATERAL evaluate_tls_session(ts.session_id)
ORDER BY session_id;

-- Retrieve certificate-validation failures.
SELECT
    wc.hostname,
    ts.session_id,
    ts.failure,
    ts.failure_message
FROM tls_sessions ts
JOIN website_connections wc
    ON wc.connection_id = ts.connection_id
WHERE ts.session_state = 'failed'
ORDER BY ts.started_at DESC;

-- Retrieve valid certificates approaching expiration.
SELECT
    certificate_id,
    common_name,
    valid_until,
    valid_until - NOW() AS remaining_validity
FROM certificates
WHERE status = 'valid'
  AND valid_until BETWEEN NOW() AND NOW() + INTERVAL '30 days'
ORDER BY valid_until;

-- Cipher-suite usage analysis.
SELECT
    cs.cipher_name,
    COUNT(ts.session_id) AS session_count,
    COUNT(ts.session_id) FILTER (
        WHERE ts.session_state = 'established'
    ) AS established_count
FROM cipher_suites cs
LEFT JOIN tls_sessions ts
    ON ts.cipher_id = cs.cipher_id
GROUP BY cs.cipher_name
ORDER BY session_count DESC, cs.cipher_name;

-- Handshake stage performance report.
SELECT
    event,
    COUNT(*) AS event_count,
    ROUND(AVG(duration_ms), 3) AS average_duration_ms,
    ROUND(MAX(duration_ms), 3) AS maximum_duration_ms,
    COUNT(*) FILTER (WHERE NOT success) AS failures
FROM handshake_events
GROUP BY event
ORDER BY event_count DESC;

-- Failed certificate-validation events.
SELECT
    session_id,
    event_time,
    description
FROM handshake_events
WHERE event = 'CERTIFICATE_VALIDATION'
  AND success = FALSE
ORDER BY event_time DESC;

-- Evaluate the active security policy against established sessions.
SELECT
    ts.session_id,
    wc.hostname,
    evaluation.eligible,
    evaluation.evaluation_result
FROM tls_sessions ts
JOIN website_connections wc
    ON wc.connection_id = ts.connection_id
CROSS JOIN LATERAL evaluate_tls_session(ts.session_id) evaluation
ORDER BY ts.session_id;

-- Reporting.
SELECT * FROM connection_security_report
ORDER BY started_at DESC;

SELECT * FROM tls_security_metrics;

-- Roll back only to the savepoint if this workflow is being
-- used as a read-only demonstration.
RELEASE SAVEPOINT before_session_processing;

COMMIT;

-- ============================================================
-- ADDITIONAL VALIDATION QUERIES
-- ============================================================

-- Certificate trust inventory.
SELECT
    c.common_name,
    ca.common_name AS issuing_authority,
    ca.trusted,
    c.status,
    c.valid_until
FROM certificates c
LEFT JOIN certificate_authorities ca
    ON ca.ca_id = c.ca_id
ORDER BY c.common_name;

-- Identify HTTP exchanges without successful TLS sessions.
SELECT
    he.exchange_id,
    he.session_id,
    ts.session_state,
    he.request_path
FROM http_exchanges he
JOIN tls_sessions ts
    ON ts.session_id = he.session_id
WHERE ts.session_state <> 'established';

-- Detect TLS policy and cipher-suite inconsistencies.
SELECT
    ts.session_id,
    wc.hostname,
    ts.negotiated_version,
    cs.cipher_name,
    sp.policy_name
FROM tls_sessions ts
JOIN website_connections wc
    ON wc.connection_id = ts.connection_id
JOIN security_policies sp
    ON sp.policy_id = ts.policy_id
LEFT JOIN cipher_suites cs
    ON cs.cipher_id = ts.cipher_id
WHERE ts.session_state = 'established'
  AND (
      cs.enabled IS DISTINCT FROM TRUE
      OR cs.authenticated_encryption IS DISTINCT FROM TRUE
  );
