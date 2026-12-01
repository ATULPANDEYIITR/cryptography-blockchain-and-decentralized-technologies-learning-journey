
-- ============================================================
-- TLS BASICS: ENTERPRISE TRANSPORT SECURITY DATABASE
-- PostgreSQL 15+
--
-- Models:
--   Organizations
--   TLS endpoints
--   Certificates
--   Certificate authorities
--   TLS policies
--   Handshake observations
--   Security checks
--   Compliance evaluation
--   Certificate lifecycle
-- ============================================================

BEGIN;

CREATE SCHEMA IF NOT EXISTS tls_security;

SET search_path TO tls_security, public;

CREATE EXTENSION IF NOT EXISTS pgcrypto;

-- ------------------------------------------------------------
-- ENUM TYPES
-- ------------------------------------------------------------

CREATE TYPE tls_protocol AS ENUM (
    'TLS_1_2',
    'TLS_1_3'
);

CREATE TYPE certificate_status AS ENUM (
    'ACTIVE',
    'EXPIRED',
    'REVOKED',
    'PENDING',
    'SUSPENDED'
);

CREATE TYPE check_status AS ENUM (
    'PASS',
    'FAIL',
    'PENDING',
    'NOT_APPLICABLE'
);

CREATE TYPE handshake_status AS ENUM (
    'SUCCESS',
    'FAILED',
    'REJECTED',
    'TIMEOUT'
);

CREATE TYPE policy_severity AS ENUM (
    'CRITICAL',
    'HIGH',
    'MEDIUM',
    'LOW'
);

-- ------------------------------------------------------------
-- ORGANIZATIONS
-- ------------------------------------------------------------

CREATE TABLE organizations (
    organization_id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    organization_name VARCHAR(150) NOT NULL UNIQUE,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- ------------------------------------------------------------
-- CERTIFICATE AUTHORITIES
-- ------------------------------------------------------------

CREATE TABLE certificate_authorities (
    ca_id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    organization_id UUID NOT NULL
        REFERENCES organizations(organization_id),

    ca_name VARCHAR(200) NOT NULL,
    fingerprint_sha256 VARCHAR(64) NOT NULL UNIQUE,
    trusted BOOLEAN NOT NULL DEFAULT FALSE,
    active BOOLEAN NOT NULL DEFAULT TRUE,

    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),

    CHECK (fingerprint_sha256 ~ '^[0-9A-Fa-f]{64}$')
);

-- ------------------------------------------------------------
-- TLS POLICIES
-- ------------------------------------------------------------

CREATE TABLE tls_policies (
    policy_id UUID PRIMARY KEY DEFAULT gen_random_uuid(),

    organization_id UUID NOT NULL
        REFERENCES organizations(organization_id),

    policy_name VARCHAR(150) NOT NULL,

    minimum_protocol tls_protocol NOT NULL DEFAULT 'TLS_1_2',
    maximum_protocol tls_protocol NOT NULL DEFAULT 'TLS_1_3',

    require_certificate_validation BOOLEAN NOT NULL DEFAULT TRUE,
    require_hostname_validation BOOLEAN NOT NULL DEFAULT TRUE,
    require_trusted_ca BOOLEAN NOT NULL DEFAULT TRUE,
    require_revocation_check BOOLEAN NOT NULL DEFAULT TRUE,
    require_forward_secrecy BOOLEAN NOT NULL DEFAULT TRUE,
    require_alpn BOOLEAN NOT NULL DEFAULT FALSE,

    allowed_alpn TEXT[] NOT NULL DEFAULT ARRAY['h2', 'http/1.1'],

    enabled BOOLEAN NOT NULL DEFAULT TRUE,

    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),

    UNIQUE (organization_id, policy_name),

    CHECK (
        CASE minimum_protocol
            WHEN 'TLS_1_2' THEN 12
            WHEN 'TLS_1_3' THEN 13
        END
        <=
        CASE maximum_protocol
            WHEN 'TLS_1_2' THEN 12
            WHEN 'TLS_1_3' THEN 13
        END
    ),

    CHECK (
        cardinality(allowed_alpn) > 0
    )
);

-- ------------------------------------------------------------
-- ENDPOINTS
-- ------------------------------------------------------------

CREATE TABLE tls_endpoints (
    endpoint_id UUID PRIMARY KEY DEFAULT gen_random_uuid(),

    organization_id UUID NOT NULL
        REFERENCES organizations(organization_id),

    policy_id UUID NOT NULL
        REFERENCES tls_policies(policy_id),

    hostname VARCHAR(253) NOT NULL,
    port INTEGER NOT NULL DEFAULT 443,

    environment VARCHAR(30) NOT NULL DEFAULT 'PRODUCTION',

    enabled BOOLEAN NOT NULL DEFAULT TRUE,

    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),

    UNIQUE (organization_id, hostname, port),

    CHECK (port BETWEEN 1 AND 65535),
    CHECK (length(hostname) > 0),
    CHECK (hostname = lower(hostname))
);

CREATE INDEX idx_tls_endpoints_organization
ON tls_endpoints(organization_id);

-- ------------------------------------------------------------
-- CERTIFICATES
-- ------------------------------------------------------------

CREATE TABLE certificates (
    certificate_id UUID PRIMARY KEY DEFAULT gen_random_uuid(),

    endpoint_id UUID NOT NULL
        REFERENCES tls_endpoints(endpoint_id),

    ca_id UUID
        REFERENCES certificate_authorities(ca_id),

    common_name VARCHAR(253) NOT NULL,

    serial_number VARCHAR(100) NOT NULL UNIQUE,

    fingerprint_sha256 VARCHAR(64) NOT NULL UNIQUE,

    san_names TEXT[] NOT NULL,

    valid_from TIMESTAMPTZ NOT NULL,
    valid_until TIMESTAMPTZ NOT NULL,

    status certificate_status NOT NULL DEFAULT 'PENDING',

    revoked_at TIMESTAMPTZ,

    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),

    CHECK (valid_until > valid_from),

    CHECK (fingerprint_sha256 ~ '^[0-9A-Fa-f]{64}$'),

    CHECK (
        status <> 'REVOKED' OR revoked_at IS NOT NULL
    )
);

CREATE INDEX idx_certificates_endpoint
ON certificates(endpoint_id);

CREATE INDEX idx_certificates_expiration
ON certificates(valid_until)
WHERE status = 'ACTIVE';

-- ------------------------------------------------------------
-- HANDSHAKE OBSERVATIONS
-- ------------------------------------------------------------

CREATE TABLE handshake_observations (
    observation_id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,

    endpoint_id UUID NOT NULL
        REFERENCES tls_endpoints(endpoint_id),

    certificate_id UUID
        REFERENCES certificates(certificate_id),

    negotiated_protocol tls_protocol,

    cipher_suite VARCHAR(150),

    alpn_protocol VARCHAR(30),

    server_name_indication VARCHAR(253),

    certificate_verified BOOLEAN NOT NULL DEFAULT FALSE,

    hostname_verified BOOLEAN NOT NULL DEFAULT FALSE,

    handshake_status handshake_status NOT NULL,

    failure_reason TEXT,

    observed_at TIMESTAMPTZ NOT NULL DEFAULT now(),

    duration_ms INTEGER,

    CHECK (
        duration_ms IS NULL OR duration_ms >= 0
    ),

    CHECK (
        handshake_status <> 'SUCCESS'
        OR (
            negotiated_protocol IS NOT NULL
            AND cipher_suite IS NOT NULL
            AND certificate_verified
            AND hostname_verified
        )
    )
);

CREATE INDEX idx_handshake_endpoint_time
ON handshake_observations(endpoint_id, observed_at DESC);

CREATE INDEX idx_handshake_failures
ON handshake_observations(observed_at DESC)
WHERE handshake_status <> 'SUCCESS';

-- ------------------------------------------------------------
-- SECURITY CHECKS
-- ------------------------------------------------------------

CREATE TABLE security_checks (
    check_id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,

    observation_id BIGINT NOT NULL
        REFERENCES handshake_observations(observation_id)
        ON DELETE CASCADE,

    check_name VARCHAR(100) NOT NULL,

    result check_status NOT NULL,

    severity policy_severity NOT NULL,

    evidence TEXT,

    checked_at TIMESTAMPTZ NOT NULL DEFAULT now(),

    UNIQUE (observation_id, check_name)
);

CREATE INDEX idx_security_checks_failures
ON security_checks(result, severity)
WHERE result = 'FAIL';

-- ------------------------------------------------------------
-- CERTIFICATE LIFECYCLE TRIGGER
-- ------------------------------------------------------------

CREATE OR REPLACE FUNCTION validate_certificate_state()
RETURNS TRIGGER
LANGUAGE plpgsql
AS $$
BEGIN
    IF NEW.status = 'ACTIVE' THEN

        IF NEW.valid_from > now() THEN
            RAISE EXCEPTION
                'Certificate cannot become active before valid_from';
        END IF;

        IF NEW.valid_until <= now() THEN
            RAISE EXCEPTION
                'Expired certificate cannot become active';
        END IF;

    END IF;

    IF NEW.status = 'REVOKED' AND NEW.revoked_at IS NULL THEN
        NEW.revoked_at := now();
    END IF;

    IF NEW.status <> 'REVOKED' THEN
        NEW.revoked_at := NULL;
    END IF;

    RETURN NEW;
END;
$$;

CREATE TRIGGER trg_validate_certificate_state
BEFORE INSERT OR UPDATE ON certificates
FOR EACH ROW
EXECUTE FUNCTION validate_certificate_state();

-- ------------------------------------------------------------
-- POLICY EVALUATION FUNCTION
-- ------------------------------------------------------------

CREATE OR REPLACE FUNCTION evaluate_endpoint(
    p_endpoint_id UUID
)
RETURNS TABLE (
    endpoint_name VARCHAR,
    negotiated_version tls_protocol,
    eligible BOOLEAN,
    violations TEXT[]
)
LANGUAGE plpgsql
AS $$
DECLARE
    v_endpoint tls_endpoints%ROWTYPE;
    v_policy tls_policies%ROWTYPE;
    v_observation handshake_observations%ROWTYPE;
    v_certificate certificates%ROWTYPE;
    v_ca certificate_authorities%ROWTYPE;

    v_violations TEXT[] := ARRAY[]::TEXT[];
BEGIN
    SELECT *
    INTO v_endpoint
    FROM tls_endpoints
    WHERE endpoint_id = p_endpoint_id;

    IF NOT FOUND THEN
        RAISE EXCEPTION 'Endpoint not found: %', p_endpoint_id;
    END IF;

    SELECT *
    INTO v_policy
    FROM tls_policies
    WHERE policy_id = v_endpoint.policy_id;

    IF NOT FOUND OR NOT v_policy.enabled THEN
        RETURN QUERY
        SELECT
            v_endpoint.hostname::VARCHAR,
            NULL::tls_protocol,
            FALSE,
            ARRAY['No enabled TLS policy'];
        RETURN;
    END IF;

    SELECT *
    INTO v_observation
    FROM handshake_observations
    WHERE endpoint_id = p_endpoint_id
    ORDER BY observed_at DESC, observation_id DESC
    LIMIT 1;

    IF NOT FOUND THEN
        v_violations := array_append(
            v_violations,
            'No handshake observation'
        );

    ELSE

        IF v_observation.handshake_status <> 'SUCCESS' THEN
            v_violations := array_append(
                v_violations,
                'Latest handshake unsuccessful'
            );
        END IF;

        IF v_observation.negotiated_protocol IS NOT NULL
           AND (
               CASE v_observation.negotiated_protocol
                   WHEN 'TLS_1_2' THEN 12
                   WHEN 'TLS_1_3' THEN 13
               END
           ) < (
               CASE v_policy.minimum_protocol
                   WHEN 'TLS_1_2' THEN 12
                   WHEN 'TLS_1_3' THEN 13
               END
           ) THEN
            v_violations := array_append(
                v_violations,
                'Protocol below minimum'
            );
        END IF;

        IF v_observation.negotiated_protocol IS NOT NULL
           AND (
               CASE v_observation.negotiated_protocol
                   WHEN 'TLS_1_2' THEN 12
                   WHEN 'TLS_1_3' THEN 13
               END
           ) > (
               CASE v_policy.maximum_protocol
                   WHEN 'TLS_1_2' THEN 12
                   WHEN 'TLS_1_3' THEN 13
               END
           ) THEN
            v_violations := array_append(
                v_violations,
                'Protocol above maximum'
            );
        END IF;

        IF v_policy.require_certificate_validation
           AND NOT v_observation.certificate_verified THEN
            v_violations := array_append(
                v_violations,
                'Certificate validation failed'
            );
        END IF;

        IF v_policy.require_hostname_validation
           AND NOT v_observation.hostname_verified THEN
            v_violations := array_append(
                v_violations,
                'Hostname validation failed'
            );
        END IF;

        IF v_policy.require_alpn
           AND (
               v_observation.alpn_protocol IS NULL
               OR NOT (
                   v_observation.alpn_protocol =
                   ANY(v_policy.allowed_alpn)
               )
           ) THEN
            v_violations := array_append(
                v_violations,
                'ALPN requirement not satisfied'
            );
        END IF;

        IF v_observation.certificate_id IS NOT NULL THEN

            SELECT *
            INTO v_certificate
            FROM certificates
            WHERE certificate_id = v_observation.certificate_id;

            IF NOT FOUND THEN
                v_violations := array_append(
                    v_violations,
                    'Certificate record missing'
                );

            ELSE

                IF v_certificate.status <> 'ACTIVE'
                   OR v_certificate.valid_from > now()
                   OR v_certificate.valid_until <= now() THEN
                    v_violations := array_append(
                        v_violations,
                        'Certificate inactive or outside validity period'
                    );
                END IF;

                IF v_policy.require_trusted_ca THEN

                    SELECT *
                    INTO v_ca
                    FROM certificate_authorities
                    WHERE ca_id = v_certificate.ca_id;

                    IF NOT FOUND
                       OR NOT v_ca.trusted
                       OR NOT v_ca.active THEN
                        v_violations := array_append(
                            v_violations,
                            'Certificate authority not trusted or inactive'
                        );
                    END IF;
                END IF;

                IF v_policy.require_hostname_validation
                   AND NOT (
                       v_endpoint.hostname =
                       ANY(v_certificate.san_names)
                   ) THEN
                    v_violations := array_append(
                        v_violations,
                        'Certificate SAN does not match endpoint'
                    );
                END IF;

            END IF;

        ELSE
            v_violations := array_append(
                v_violations,
                'No certificate associated with observation'
            );
        END IF;

        IF v_policy.require_revocation_check THEN

            IF NOT EXISTS (
                SELECT 1
                FROM security_checks sc
                WHERE sc.observation_id =
                      v_observation.observation_id
                  AND sc.check_name = 'REVOCATION'
                  AND sc.result = 'PASS'
            ) THEN
                v_violations := array_append(
                    v_violations,
                    'Revocation verification not passed'
                );
            END IF;
        END IF;

    END IF;

    IF EXISTS (
        SELECT 1
        FROM security_checks sc
        WHERE sc.observation_id = v_observation.observation_id
          AND sc.result IN ('FAIL', 'PENDING')
    ) THEN
        v_violations := array_append(
            v_violations,
            'Security checks contain failures or pending results'
        );
    END IF;

    RETURN QUERY
    SELECT
        v_endpoint.hostname::VARCHAR,
        v_observation.negotiated_protocol,
        cardinality(v_violations) = 0,
        v_violations;
END;
$$;

-- ------------------------------------------------------------
-- COMPLIANCE VIEW
-- ------------------------------------------------------------

CREATE OR REPLACE VIEW endpoint_compliance AS
SELECT
    e.endpoint_id,
    o.organization_name,
    e.hostname,
    e.port,
    p.policy_name,
    evaluation.negotiated_version,
    evaluation.eligible,
    evaluation.violations
FROM tls_endpoints e
JOIN organizations o
    ON o.organization_id = e.organization_id
JOIN tls_policies p
    ON p.policy_id = e.policy_id
CROSS JOIN LATERAL evaluate_endpoint(e.endpoint_id) evaluation;

-- ------------------------------------------------------------
-- CERTIFICATE EXPIRATION REPORT
-- ------------------------------------------------------------

CREATE OR REPLACE VIEW certificate_expiration_report AS
SELECT
    e.hostname,
    c.common_name,
    c.serial_number,
    c.valid_until,
    c.status,
    EXTRACT(
        DAY FROM (c.valid_until - now())
    )::INTEGER AS days_remaining
FROM certificates c
JOIN tls_endpoints e
    ON e.endpoint_id = c.endpoint_id
WHERE c.status = 'ACTIVE';

-- ------------------------------------------------------------
-- SAMPLE DATA
-- ------------------------------------------------------------

INSERT INTO organizations (organization_name)
VALUES
    ('Example Financial Services'),
    ('Example Technology Division');

INSERT INTO certificate_authorities (
    organization_id,
    ca_name,
    fingerprint_sha256,
    trusted,
    active
)
SELECT
    organization_id,
    'Example Root CA',
    repeat('A', 64),
    TRUE,
    TRUE
FROM organizations
WHERE organization_name = 'Example Financial Services';

INSERT INTO tls_policies (
    organization_id,
    policy_name,
    minimum_protocol,
    maximum_protocol,
    require_certificate_validation,
    require_hostname_validation,
    require_trusted_ca,
    require_revocation_check,
    require_forward_secrecy,
    require_alpn,
    allowed_alpn
)
SELECT
    organization_id,
    'Production TLS Policy',
    'TLS_1_2',
    'TLS_1_3',
    TRUE,
    TRUE,
    TRUE,
    TRUE,
    TRUE,
    TRUE,
    ARRAY['h2', 'http/1.1']
FROM organizations
WHERE organization_name = 'Example Financial Services';

INSERT INTO tls_endpoints (
    organization_id,
    policy_id,
    hostname,
    port,
    environment
)
SELECT
    o.organization_id,
    p.policy_id,
    endpoints.hostname,
    443,
    'PRODUCTION'
FROM organizations o
JOIN tls_policies p
    ON p.organization_id = o.organization_id
CROSS JOIN (
    VALUES
        ('api.example.com'),
        ('payments.example.com')
) AS endpoints(hostname)
WHERE o.organization_name = 'Example Financial Services';

INSERT INTO certificates (
    endpoint_id,
    ca_id,
    common_name,
    serial_number,
    fingerprint_sha256,
    san_names,
    valid_from,
    valid_until,
    status
)
SELECT
    e.endpoint_id,
    ca.ca_id,
    e.hostname,
    CASE
        WHEN e.hostname = 'api.example.com' THEN 'CERT-1001'
        ELSE 'CERT-1002'
    END,
    CASE
        WHEN e.hostname = 'api.example.com' THEN repeat('B', 64)
        ELSE repeat('C', 64)
    END,
    ARRAY[e.hostname],
    now() - INTERVAL '30 days',
    now() + INTERVAL '365 days',
    'ACTIVE'
FROM tls_endpoints e
JOIN certificate_authorities ca
    ON ca.organization_id = e.organization_id
WHERE e.hostname IN (
    'api.example.com',
    'payments.example.com'
);

-- ------------------------------------------------------------
-- SUCCESSFUL HANDSHAKE
-- ------------------------------------------------------------

INSERT INTO handshake_observations (
    endpoint_id,
    certificate_id,
    negotiated_protocol,
    cipher_suite,
    alpn_protocol,
    server_name_indication,
    certificate_verified,
    hostname_verified,
    handshake_status,
    duration_ms
)
SELECT
    e.endpoint_id,
    c.certificate_id,
    'TLS_1_3',
    'TLS_AES_128_GCM_SHA256',
    'h2',
    e.hostname,
    TRUE,
    TRUE,
    'SUCCESS',
    42
FROM tls_endpoints e
JOIN certificates c
    ON c.endpoint_id = e.endpoint_id
WHERE e.hostname = 'api.example.com';

-- ------------------------------------------------------------
-- FAILED HANDSHAKE
-- ------------------------------------------------------------

INSERT INTO handshake_observations (
    endpoint_id,
    negotiated_protocol,
    cipher_suite,
    certificate_verified,
    hostname_verified,
    handshake_status,
    failure_reason,
    duration_ms
)
SELECT
    endpoint_id,
    NULL,
    NULL,
    FALSE,
    FALSE,
    'FAILED',
    'Certificate validation failed during handshake',
    15
FROM tls_endpoints
WHERE hostname = 'payments.example.com';

-- ------------------------------------------------------------
-- SECURITY EVIDENCE
-- ------------------------------------------------------------

INSERT INTO security_checks (
    observation_id,
    check_name,
    result,
    severity,
    evidence
)
SELECT
    observation_id,
    check_name,
    'PASS',
    'HIGH',
    evidence
FROM handshake_observations
CROSS JOIN (
    VALUES
        ('REVOCATION', 'Certificate revocation check passed'),
        ('CIPHER_POLICY', 'Approved authenticated encryption cipher')
) AS checks(check_name, evidence)
WHERE handshake_status = 'SUCCESS';

-- ------------------------------------------------------------
-- TRANSACTIONAL WORKFLOW: CERTIFICATE REVOCATION
-- ------------------------------------------------------------

SAVEPOINT before_revocation;

-- Demonstrates a certificate lifecycle update.
UPDATE certificates
SET status = 'REVOKED',
    revoked_at = now()
WHERE serial_number = 'CERT-1002';

-- Confirm the state.
SELECT
    serial_number,
    status,
    revoked_at
FROM certificates
WHERE serial_number = 'CERT-1002';

-- The demonstration update is retained in this transaction.
-- ROLLBACK TO SAVEPOINT before_revocation;
-- Uncomment the previous statement to undo the revocation.

-- ------------------------------------------------------------
-- RETRIEVAL: TLS ENDPOINT INVENTORY
-- ------------------------------------------------------------

SELECT
    e.hostname,
    e.port,
    e.environment,
    p.minimum_protocol,
    p.maximum_protocol,
    e.enabled
FROM tls_endpoints e
JOIN tls_policies p
    ON p.policy_id = e.policy_id
ORDER BY e.hostname;

-- ------------------------------------------------------------
-- VALIDATION: CERTIFICATE STATUS
-- ------------------------------------------------------------

SELECT
    e.hostname,
    c.common_name,
    c.status,
    c.valid_from,
    c.valid_until,
    c.valid_until > now() AS within_expiration_date
FROM certificates c
JOIN tls_endpoints e
    ON e.endpoint_id = c.endpoint_id;

-- ------------------------------------------------------------
-- EVALUATION: ENDPOINT ELIGIBILITY
-- ------------------------------------------------------------

SELECT *
FROM endpoint_compliance
ORDER BY hostname;

-- ------------------------------------------------------------
-- AGGREGATION: HANDSHAKE SUCCESS RATES
-- ------------------------------------------------------------

SELECT
    e.hostname,
    COUNT(h.observation_id) AS total_handshakes,
    COUNT(*) FILTER (
        WHERE h.handshake_status = 'SUCCESS'
    ) AS successful_handshakes,
    COUNT(*) FILTER (
        WHERE h.handshake_status <> 'SUCCESS'
    ) AS failed_handshakes,
    ROUND(
        100.0 *
        COUNT(*) FILTER (
            WHERE h.handshake_status = 'SUCCESS'
        ) /
        NULLIF(COUNT(h.observation_id), 0),
        2
    ) AS success_percentage
FROM tls_endpoints e
LEFT JOIN handshake_observations h
    ON h.endpoint_id = e.endpoint_id
GROUP BY e.endpoint_id, e.hostname
ORDER BY e.hostname;

-- ------------------------------------------------------------
-- REPORTING: CERTIFICATES EXPIRING WITHIN 30 DAYS
-- ------------------------------------------------------------

SELECT *
FROM certificate_expiration_report
WHERE days_remaining BETWEEN 0 AND 30
ORDER BY days_remaining;

-- ------------------------------------------------------------
-- WORKFLOW PROCESSING: LATEST HANDSHAKE PER ENDPOINT
-- ------------------------------------------------------------

WITH latest_observations AS (
    SELECT DISTINCT ON (endpoint_id)
        endpoint_id,
        observation_id,
        handshake_status,
        negotiated_protocol,
        observed_at
    FROM handshake_observations
    ORDER BY endpoint_id, observed_at DESC, observation_id DESC
)
SELECT
    e.hostname,
    l.handshake_status,
    l.negotiated_protocol,
    l.observed_at
FROM tls_endpoints e
LEFT JOIN latest_observations l
    ON l.endpoint_id = e.endpoint_id
ORDER BY e.hostname;

-- ------------------------------------------------------------
-- POLICY FAILURE REPORT
-- ------------------------------------------------------------

SELECT
    e.hostname,
    sc.check_name,
    sc.result,
    sc.severity,
    sc.evidence
FROM security_checks sc
JOIN handshake_observations h
    ON h.observation_id = sc.observation_id
JOIN tls_endpoints e
    ON e.endpoint_id = h.endpoint_id
WHERE sc.result IN ('FAIL', 'PENDING')
ORDER BY sc.severity, e.hostname;

-- ------------------------------------------------------------
-- FINAL COMPLIANCE COUNTS
-- ------------------------------------------------------------

SELECT
    COUNT(*) AS total_endpoints,
    COUNT(*) FILTER (
        WHERE eligible
    ) AS compliant_endpoints,
    COUNT(*) FILTER (
        WHERE NOT eligible
    ) AS non_compliant_endpoints
FROM endpoint_compliance;

COMMIT;
