/*
    PUBLIC KEY INFRASTRUCTURE (PKI)
    PostgreSQL 15+

    Models:
      - Certificate authorities
      - Root and intermediate CAs
      - Public-key metadata
      - Certificate issuance
      - Certificate lifecycle
      - Certificate revocation
      - CRL publication
      - OCSP-style status records
      - Trust anchors
      - Certificate validation attempts
      - Digital-signature verification records
      - Administrative audit events

    Cryptographic signatures are generated and verified by application
    cryptographic libraries. PostgreSQL stores signature bytes and
    verification outcomes; it does not implement RSA cryptography.

    All example cryptographic values are explicitly illustrative.
*/

BEGIN;

CREATE SCHEMA IF NOT EXISTS pki;

SET search_path TO pki, public;

-- =========================================================
-- 1. ENUM TYPES
-- =========================================================

CREATE TYPE ca_type AS ENUM (
    'ROOT',
    'INTERMEDIATE'
);

CREATE TYPE certificate_type AS ENUM (
    'CA',
    'SERVER',
    'CLIENT',
    'CODE_SIGNING',
    'EMAIL'
);

CREATE TYPE certificate_status AS ENUM (
    'ACTIVE',
    'REVOKED',
    'EXPIRED',
    'SUSPENDED'
);

CREATE TYPE revocation_reason AS ENUM (
    'UNSPECIFIED',
    'KEY_COMPROMISE',
    'CA_COMPROMISE',
    'AFFILIATION_CHANGED',
    'SUPERSEDED',
    'CESSATION_OF_OPERATION',
    'CERTIFICATE_HOLD',
    'PRIVILEGE_WITHDRAWN'
);

CREATE TYPE validation_result AS ENUM (
    'VALID',
    'INVALID_SIGNATURE',
    'UNTRUSTED_ISSUER',
    'EXPIRED',
    'NOT_YET_VALID',
    'REVOKED',
    'CHAIN_FAILURE',
    'PURPOSE_MISMATCH',
    'POLICY_FAILURE'
);

CREATE TYPE audit_action AS ENUM (
    'CA_CREATED',
    'CERTIFICATE_ISSUED',
    'CERTIFICATE_REVOKED',
    'CERTIFICATE_SUSPENDED',
    'CERTIFICATE_REINSTATED',
    'CRL_PUBLISHED',
    'TRUST_ANCHOR_ADDED',
    'TRUST_ANCHOR_REMOVED',
    'VALIDATION_PERFORMED'
);

-- =========================================================
-- 2. CERTIFICATE AUTHORITIES
-- =========================================================

CREATE TABLE certificate_authorities (
    ca_id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,

    ca_name VARCHAR(200) NOT NULL UNIQUE,

    ca_type ca_type NOT NULL,

    parent_ca_id BIGINT
        REFERENCES certificate_authorities(ca_id),

    certificate_serial VARCHAR(64) NOT NULL UNIQUE,

    public_key_fingerprint CHAR(64) NOT NULL UNIQUE,

    public_key_algorithm VARCHAR(40) NOT NULL,

    key_size INTEGER NOT NULL,

    signature_algorithm VARCHAR(80) NOT NULL,

    path_length_constraint INTEGER,

    not_before TIMESTAMPTZ NOT NULL,

    not_after TIMESTAMPTZ NOT NULL,

    active BOOLEAN NOT NULL DEFAULT TRUE,

    created_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,

    CONSTRAINT valid_ca_key_size
        CHECK (key_size >= 2048),

    CONSTRAINT valid_ca_dates
        CHECK (not_after > not_before),

    CONSTRAINT valid_path_length
        CHECK (
            path_length_constraint IS NULL
            OR path_length_constraint >= 0
        ),

    CONSTRAINT root_parent_consistency
        CHECK (
            (ca_type = 'ROOT' AND parent_ca_id IS NULL)
            OR
            (ca_type = 'INTERMEDIATE' AND parent_ca_id IS NOT NULL)
        )
);

CREATE INDEX idx_ca_parent
    ON certificate_authorities(parent_ca_id);

CREATE INDEX idx_ca_active
    ON certificate_authorities(active, ca_type);

-- =========================================================
-- 3. CERTIFICATES
-- =========================================================

CREATE TABLE certificates (
    certificate_id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,

    serial_number VARCHAR(64) NOT NULL UNIQUE,

    subject VARCHAR(255) NOT NULL,

    subject_common_name VARCHAR(255),

    subject_alternative_names TEXT[] NOT NULL DEFAULT '{}',

    issuer_ca_id BIGINT NOT NULL
        REFERENCES certificate_authorities(ca_id),

    certificate_type certificate_type NOT NULL,

    public_key_fingerprint CHAR(64) NOT NULL,

    public_key_algorithm VARCHAR(40) NOT NULL,

    key_size INTEGER NOT NULL,

    signature_algorithm VARCHAR(80) NOT NULL,

    certificate_signature BYTEA NOT NULL,

    not_before TIMESTAMPTZ NOT NULL,

    not_after TIMESTAMPTZ NOT NULL,

    status certificate_status NOT NULL DEFAULT 'ACTIVE',

    is_ca BOOLEAN NOT NULL DEFAULT FALSE,

    path_length_constraint INTEGER,

    key_usage TEXT[] NOT NULL DEFAULT '{}',

    extended_key_usage TEXT[] NOT NULL DEFAULT '{}',

    issued_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,

    created_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,

    CONSTRAINT valid_certificate_key_size
        CHECK (key_size >= 2048),

    CONSTRAINT valid_certificate_dates
        CHECK (not_after > not_before),

    CONSTRAINT valid_certificate_path_length
        CHECK (
            path_length_constraint IS NULL
            OR path_length_constraint >= 0
        ),

    CONSTRAINT ca_type_consistency
        CHECK (
            (certificate_type = 'CA' AND is_ca = TRUE)
            OR
            (certificate_type <> 'CA' AND is_ca = FALSE)
        ),

    CONSTRAINT valid_certificate_signature
        CHECK (octet_length(certificate_signature) > 0)
);

CREATE INDEX idx_cert_issuer
    ON certificates(issuer_ca_id);

CREATE INDEX idx_cert_status
    ON certificates(status);

CREATE INDEX idx_cert_validity
    ON certificates(not_before, not_after);

CREATE INDEX idx_cert_subject
    ON certificates(subject);

CREATE INDEX idx_cert_fingerprint
    ON certificates(public_key_fingerprint);

CREATE INDEX idx_cert_active_expiry
    ON certificates(not_after)
    WHERE status = 'ACTIVE';

-- =========================================================
-- 4. TRUST ANCHORS
-- =========================================================

CREATE TABLE trust_anchors (
    trust_anchor_id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,

    ca_id BIGINT NOT NULL
        REFERENCES certificate_authorities(ca_id),

    trusted_by VARCHAR(150) NOT NULL,

    purpose TEXT[] NOT NULL DEFAULT '{}',

    valid_from TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,

    valid_until TIMESTAMPTZ,

    enabled BOOLEAN NOT NULL DEFAULT TRUE,

    created_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,

    UNIQUE (ca_id, trusted_by),

    CHECK (
        valid_until IS NULL
        OR valid_until > valid_from
    )
);

CREATE INDEX idx_trust_anchor_enabled
    ON trust_anchors(ca_id, enabled);

-- =========================================================
-- 5. CERTIFICATE REVOCATION
-- =========================================================

CREATE TABLE certificate_revocations (
    revocation_id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,

    certificate_id BIGINT NOT NULL UNIQUE
        REFERENCES certificates(certificate_id),

    reason revocation_reason NOT NULL,

    revoked_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,

    revoked_by VARCHAR(150) NOT NULL,

    invalidity_date TIMESTAMPTZ,

    remarks TEXT,

    CONSTRAINT valid_revocation_actor
        CHECK (length(trim(revoked_by)) > 0)
);

CREATE INDEX idx_revocation_date
    ON certificate_revocations(revoked_at DESC);

-- =========================================================
-- 6. CERTIFICATE REVOCATION LISTS
-- =========================================================

CREATE TABLE certificate_revocation_lists (
    crl_id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,

    issuer_ca_id BIGINT NOT NULL
        REFERENCES certificate_authorities(ca_id),

    crl_number BIGINT NOT NULL,

    this_update TIMESTAMPTZ NOT NULL,

    next_update TIMESTAMPTZ NOT NULL,

    signature BYTEA NOT NULL,

    revoked_count INTEGER NOT NULL DEFAULT 0,

    created_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,

    UNIQUE (issuer_ca_id, crl_number),

    CHECK (crl_number >= 1),

    CHECK (next_update > this_update),

    CHECK (revoked_count >= 0)
);

CREATE INDEX idx_crl_freshness
    ON certificate_revocation_lists(
        issuer_ca_id,
        next_update DESC
    );

-- =========================================================
-- 7. OCSP-STYLE STATUS RECORDS
-- =========================================================

CREATE TABLE ocsp_responses (
    response_id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,

    certificate_id BIGINT NOT NULL
        REFERENCES certificates(certificate_id),

    issuer_ca_id BIGINT NOT NULL
        REFERENCES certificate_authorities(ca_id),

    status certificate_status NOT NULL,

    produced_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,

    this_update TIMESTAMPTZ NOT NULL,

    next_update TIMESTAMPTZ NOT NULL,

    response_signature BYTEA NOT NULL,

    responder_name VARCHAR(200) NOT NULL,

    CHECK (next_update > this_update)
);

CREATE INDEX idx_ocsp_certificate
    ON ocsp_responses(certificate_id, produced_at DESC);

CREATE INDEX idx_ocsp_expiry
    ON ocsp_responses(next_update);

-- =========================================================
-- 8. VALIDATION AUDIT
-- =========================================================

CREATE TABLE certificate_validation_events (
    validation_id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,

    certificate_id BIGINT NOT NULL
        REFERENCES certificates(certificate_id),

    validator_name VARCHAR(150) NOT NULL,

    validation_time TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,

    result validation_result NOT NULL,

    chain_depth INTEGER NOT NULL DEFAULT 0,

    revocation_checked BOOLEAN NOT NULL DEFAULT FALSE,

    policy_name VARCHAR(150),

    details TEXT,

    CHECK (chain_depth >= 0)
);

CREATE INDEX idx_validation_certificate
    ON certificate_validation_events(
        certificate_id,
        validation_time DESC
    );

CREATE INDEX idx_validation_failures
    ON certificate_validation_events(result, validation_time DESC)
    WHERE result <> 'VALID';

-- =========================================================
-- 9. DIGITAL SIGNATURE AUDIT
-- =========================================================

CREATE TABLE digital_signature_events (
    signature_event_id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,

    certificate_id BIGINT NOT NULL
        REFERENCES certificates(certificate_id),

    signature_algorithm VARCHAR(80) NOT NULL,

    data_digest CHAR(64) NOT NULL,

    signature BYTEA NOT NULL,

    verification_success BOOLEAN NOT NULL,

    verifier_name VARCHAR(150) NOT NULL,

    verified_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP
);

CREATE INDEX idx_signature_certificate
    ON digital_signature_events(certificate_id, verified_at DESC);

CREATE INDEX idx_signature_failures
    ON digital_signature_events(verified_at DESC)
    WHERE verification_success = FALSE;

-- =========================================================
-- 10. AUDIT EVENTS
-- =========================================================

CREATE TABLE pki_audit_events (
    audit_id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,

    action audit_action NOT NULL,

    entity_type VARCHAR(80) NOT NULL,

    entity_id BIGINT,

    actor VARCHAR(150) NOT NULL,

    event_time TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,

    details JSONB NOT NULL DEFAULT '{}'::JSONB,

    CHECK (length(trim(actor)) > 0)
);

CREATE INDEX idx_audit_entity
    ON pki_audit_events(entity_type, entity_id, event_time DESC);

CREATE INDEX idx_audit_action
    ON pki_audit_events(action, event_time DESC);

CREATE INDEX idx_audit_details
    ON pki_audit_events USING GIN(details);

-- =========================================================
-- 11. CA HIERARCHY VALIDATION
-- =========================================================

CREATE OR REPLACE FUNCTION validate_ca_hierarchy()
RETURNS TRIGGER
LANGUAGE plpgsql
AS $$
DECLARE
    parent_type ca_type;
    parent_active BOOLEAN;
    parent_expiry TIMESTAMPTZ;
    parent_path_length INTEGER;
BEGIN
    IF NEW.ca_type = 'ROOT' THEN
        IF NEW.parent_ca_id IS NOT NULL THEN
            RAISE EXCEPTION 'Root CA cannot have a parent';
        END IF;

        RETURN NEW;
    END IF;

    SELECT
        ca_type,
        active,
        not_after,
        path_length_constraint
    INTO
        parent_type,
        parent_active,
        parent_expiry,
        parent_path_length
    FROM certificate_authorities
    WHERE ca_id = NEW.parent_ca_id;

    IF NOT FOUND THEN
        RAISE EXCEPTION 'Parent CA does not exist';
    END IF;

    IF NOT parent_active THEN
        RAISE EXCEPTION 'Parent CA is inactive';
    END IF;

    IF NEW.not_after > parent_expiry THEN
        RAISE EXCEPTION
            'Child CA cannot outlive its parent CA';
    END IF;

    IF parent_path_length IS NOT NULL
       AND parent_path_length < 1 THEN
        RAISE EXCEPTION
            'Parent CA path-length constraint exceeded';
    END IF;

    IF NEW.ca_id = NEW.parent_ca_id THEN
        RAISE EXCEPTION 'CA cannot be its own parent';
    END IF;

    RETURN NEW;
END;
$$;

CREATE TRIGGER trg_validate_ca_hierarchy
BEFORE INSERT OR UPDATE OF
    parent_ca_id,
    not_after,
    ca_type
ON certificate_authorities
FOR EACH ROW
EXECUTE FUNCTION validate_ca_hierarchy();

-- =========================================================
-- 12. CERTIFICATE ISSUANCE VALIDATION
-- =========================================================

CREATE OR REPLACE FUNCTION validate_certificate_issuer()
RETURNS TRIGGER
LANGUAGE plpgsql
AS $$
DECLARE
    issuer_active BOOLEAN;
    issuer_expiry TIMESTAMPTZ;
BEGIN
    SELECT active, not_after
    INTO issuer_active, issuer_expiry
    FROM certificate_authorities
    WHERE ca_id = NEW.issuer_ca_id
    FOR SHARE;

    IF NOT FOUND THEN
        RAISE EXCEPTION 'Issuer CA does not exist';
    END IF;

    IF NOT issuer_active THEN
        RAISE EXCEPTION 'Issuer CA is inactive';
    END IF;

    IF NEW.not_after > issuer_expiry THEN
        RAISE EXCEPTION
            'Certificate cannot outlive its issuer CA';
    END IF;

    IF NEW.certificate_type = 'CA' AND NOT NEW.is_ca THEN
        RAISE EXCEPTION 'CA certificate must set is_ca';
    END IF;

    RETURN NEW;
END;
$$;

CREATE TRIGGER trg_validate_certificate_issuer
BEFORE INSERT OR UPDATE OF issuer_ca_id, not_after, certificate_type
ON certificates
FOR EACH ROW
EXECUTE FUNCTION validate_certificate_issuer();

-- =========================================================
-- 13. REVOCATION STATUS SYNCHRONIZATION
-- =========================================================

CREATE OR REPLACE FUNCTION synchronize_revocation_status()
RETURNS TRIGGER
LANGUAGE plpgsql
AS $$
BEGIN
    UPDATE certificates
    SET status = 'REVOKED'
    WHERE certificate_id = NEW.certificate_id;

    INSERT INTO pki_audit_events (
        action,
        entity_type,
        entity_id,
        actor,
        details
    )
    VALUES (
        'CERTIFICATE_REVOKED',
        'CERTIFICATE',
        NEW.certificate_id,
        NEW.revoked_by,
        jsonb_build_object(
            'reason', NEW.reason,
            'revoked_at', NEW.revoked_at
        )
    );

    RETURN NEW;
END;
$$;

CREATE TRIGGER trg_synchronize_revocation
AFTER INSERT ON certificate_revocations
FOR EACH ROW
EXECUTE FUNCTION synchronize_revocation_status();

-- =========================================================
-- 14. CA CREATION AUDIT
-- =========================================================

CREATE OR REPLACE FUNCTION audit_ca_creation()
RETURNS TRIGGER
LANGUAGE plpgsql
AS $$
BEGIN
    INSERT INTO pki_audit_events (
        action,
        entity_type,
        entity_id,
        actor,
        details
    )
    VALUES (
        'CA_CREATED',
        'CERTIFICATE_AUTHORITY',
        NEW.ca_id,
        'pki-system',
        jsonb_build_object(
            'name', NEW.ca_name,
            'type', NEW.ca_type
        )
    );

    RETURN NEW;
END;
$$;

CREATE TRIGGER trg_audit_ca_creation
AFTER INSERT ON certificate_authorities
FOR EACH ROW
EXECUTE FUNCTION audit_ca_creation();

-- =========================================================
-- 15. CERTIFICATE STATUS FUNCTION
-- =========================================================

CREATE OR REPLACE FUNCTION get_certificate_status(
    p_certificate_id BIGINT,
    p_check_time TIMESTAMPTZ DEFAULT CURRENT_TIMESTAMP
)
RETURNS certificate_status
LANGUAGE plpgsql
STABLE
AS $$
DECLARE
    current_status certificate_status;
    start_time TIMESTAMPTZ;
    expiry_time TIMESTAMPTZ;
BEGIN
    SELECT status, not_before, not_after
    INTO current_status, start_time, expiry_time
    FROM certificates
    WHERE certificate_id = p_certificate_id;

    IF NOT FOUND THEN
        RAISE EXCEPTION 'Certificate not found';
    END IF;

    IF current_status = 'REVOKED' THEN
        RETURN 'REVOKED';
    END IF;

    IF current_status = 'SUSPENDED' THEN
        RETURN 'SUSPENDED';
    END IF;

    IF p_check_time < start_time THEN
        RETURN 'SUSPENDED';
    END IF;

    IF p_check_time > expiry_time THEN
        RETURN 'EXPIRED';
    END IF;

    RETURN 'ACTIVE';
END;
$$;

-- =========================================================
-- 16. CERTIFICATE VALIDATION FUNCTION
-- =========================================================

CREATE OR REPLACE FUNCTION validate_certificate_metadata(
    p_certificate_id BIGINT,
    p_validator VARCHAR(150)
)
RETURNS validation_result
LANGUAGE plpgsql
AS $$
DECLARE
    cert certificates%ROWTYPE;
    issuer certificate_authorities%ROWTYPE;
    outcome validation_result;
BEGIN
    SELECT *
    INTO cert
    FROM certificates
    WHERE certificate_id = p_certificate_id;

    IF NOT FOUND THEN
        RAISE EXCEPTION 'Certificate not found';
    END IF;

    SELECT *
    INTO issuer
    FROM certificate_authorities
    WHERE ca_id = cert.issuer_ca_id;

    IF NOT FOUND OR NOT issuer.active THEN
        outcome := 'UNTRUSTED_ISSUER';

    ELSIF CURRENT_TIMESTAMP < cert.not_before THEN
        outcome := 'NOT_YET_VALID';

    ELSIF CURRENT_TIMESTAMP > cert.not_after THEN
        outcome := 'EXPIRED';

    ELSIF cert.status = 'REVOKED' OR EXISTS (
        SELECT 1
        FROM certificate_revocations
        WHERE certificate_id = cert.certificate_id
    ) THEN
        outcome := 'REVOKED';

    ELSE
        /*
         * This database function checks metadata only.
         * The application must separately verify the certificate
         * signature and the complete X.509 trust chain.
         */
        outcome := 'VALID';
    END IF;

    INSERT INTO certificate_validation_events (
        certificate_id,
        validator_name,
        result,
        revocation_checked,
        details
    )
    VALUES (
        p_certificate_id,
        p_validator,
        outcome,
        TRUE,
        'Metadata-level validation'
    );

    INSERT INTO pki_audit_events (
        action,
        entity_type,
        entity_id,
        actor,
        details
    )
    VALUES (
        'VALIDATION_PERFORMED',
        'CERTIFICATE',
        p_certificate_id,
        p_validator,
        jsonb_build_object('result', outcome)
    );

    RETURN outcome;
END;
$$;

-- =========================================================
-- 17. CRL PUBLICATION PROCEDURE
-- =========================================================

CREATE OR REPLACE PROCEDURE publish_crl(
    p_issuer_ca_id BIGINT,
    p_signature BYTEA,
    p_validity_hours INTEGER DEFAULT 24
)
LANGUAGE plpgsql
AS $$
DECLARE
    next_number BIGINT;
    revoked_total INTEGER;
    publication_time TIMESTAMPTZ := CURRENT_TIMESTAMP;
BEGIN
    IF p_validity_hours <= 0 THEN
        RAISE EXCEPTION 'CRL validity must be positive';
    END IF;

    IF octet_length(p_signature) = 0 THEN
        RAISE EXCEPTION 'CRL signature is required';
    END IF;

    PERFORM 1
    FROM certificate_authorities
    WHERE ca_id = p_issuer_ca_id
      AND active = TRUE
    FOR UPDATE;

    IF NOT FOUND THEN
        RAISE EXCEPTION 'Active issuer CA not found';
    END IF;

    SELECT COALESCE(MAX(crl_number), 0) + 1
    INTO next_number
    FROM certificate_revocation_lists
    WHERE issuer_ca_id = p_issuer_ca_id;

    SELECT COUNT(*)::INTEGER
    INTO revoked_total
    FROM certificate_revocations r
    JOIN certificates c
      ON c.certificate_id = r.certificate_id
    WHERE c.issuer_ca_id = p_issuer_ca_id;

    INSERT INTO certificate_revocation_lists (
        issuer_ca_id,
        crl_number,
        this_update,
        next_update,
        signature,
        revoked_count
    )
    VALUES (
        p_issuer_ca_id,
        next_number,
        publication_time,
        publication_time + make_interval(
            hours => p_validity_hours
        ),
        p_signature,
        revoked_total
    );

    INSERT INTO pki_audit_events (
        action,
        entity_type,
        entity_id,
        actor,
        details
    )
    VALUES (
        'CRL_PUBLISHED',
        'CERTIFICATE_AUTHORITY',
        p_issuer_ca_id,
        'pki-system',
        jsonb_build_object(
            'crl_number', next_number,
            'revoked_count', revoked_total
        )
    );
END;
$$;

-- =========================================================
-- 18. SAMPLE ROOT CA
-- =========================================================

INSERT INTO certificate_authorities (
    ca_name,
    ca_type,
    certificate_serial,
    public_key_fingerprint,
    public_key_algorithm,
    key_size,
    signature_algorithm,
    path_length_constraint,
    not_before,
    not_after
)
VALUES (
    'Enterprise Root CA',
    'ROOT',
    'ROOT-2026-0001',
    repeat('a', 64),
    'RSA',
    4096,
    'SHA256WITHRSA',
    2,
    CURRENT_TIMESTAMP - INTERVAL '30 days',
    CURRENT_TIMESTAMP + INTERVAL '10 years'
);

-- =========================================================
-- 19. SAMPLE INTERMEDIATE CA
-- =========================================================

INSERT INTO certificate_authorities (
    ca_name,
    ca_type,
    parent_ca_id,
    certificate_serial,
    public_key_fingerprint,
    public_key_algorithm,
    key_size,
    signature_algorithm,
    path_length_constraint,
    not_before,
    not_after
)
SELECT
    'Enterprise Issuing CA',
    'INTERMEDIATE',
    ca_id,
    'INT-2026-0001',
    repeat('b', 64),
    'RSA',
    3072,
    'SHA256WITHRSA',
    1,
    CURRENT_TIMESTAMP - INTERVAL '10 days',
    CURRENT_TIMESTAMP + INTERVAL '5 years'
FROM certificate_authorities
WHERE ca_name = 'Enterprise Root CA';

-- =========================================================
-- 20. TRUST ANCHOR
-- =========================================================

INSERT INTO trust_anchors (
    ca_id,
    trusted_by,
    purpose
)
SELECT
    ca_id,
    'enterprise-validation-service',
    ARRAY['TLS', 'INTERNAL_AUTHENTICATION']
FROM certificate_authorities
WHERE ca_name = 'Enterprise Root CA';

-- =========================================================
-- 21. SAMPLE CERTIFICATES
-- =========================================================

INSERT INTO certificates (
    serial_number,
    subject,
    subject_common_name,
    subject_alternative_names,
    issuer_ca_id,
    certificate_type,
    public_key_fingerprint,
    public_key_algorithm,
    key_size,
    signature_algorithm,
    certificate_signature,
    not_before,
    not_after,
    key_usage,
    extended_key_usage
)
SELECT
    'CERT-SERVER-001',
    'CN=payments.example.org,O=Example Enterprise',
    'payments.example.org',
    ARRAY[
        'payments.example.org',
        'api.example.org'
    ],
    ca_id,
    'SERVER',
    repeat('c', 64),
    'RSA',
    2048,
    'SHA256WITHRSA',
    decode('aabbccdd', 'hex'),
    CURRENT_TIMESTAMP - INTERVAL '1 day',
    CURRENT_TIMESTAMP + INTERVAL '365 days',
    ARRAY['DIGITAL_SIGNATURE', 'KEY_ENCIPHERMENT'],
    ARRAY['SERVER_AUTH']
FROM certificate_authorities
WHERE ca_name = 'Enterprise Issuing CA';

INSERT INTO certificates (
    serial_number,
    subject,
    subject_common_name,
    issuer_ca_id,
    certificate_type,
    public_key_fingerprint,
    public_key_algorithm,
    key_size,
    signature_algorithm,
    certificate_signature,
    not_before,
    not_after,
    key_usage,
    extended_key_usage
)
SELECT
    'CERT-CLIENT-001',
    'CN=payment-service-client,O=Example Enterprise',
    'payment-service-client',
    ca_id,
    'CLIENT',
    repeat('d', 64),
    'RSA',
    2048,
    'SHA256WITHRSA',
    decode('11223344', 'hex'),
    CURRENT_TIMESTAMP - INTERVAL '1 day',
    CURRENT_TIMESTAMP + INTERVAL '180 days',
    ARRAY['DIGITAL_SIGNATURE'],
    ARRAY['CLIENT_AUTH']
FROM certificate_authorities
WHERE ca_name = 'Enterprise Issuing CA';

INSERT INTO certificates (
    serial_number,
    subject,
    subject_common_name,
    issuer_ca_id,
    certificate_type,
    public_key_fingerprint,
    public_key_algorithm,
    key_size,
    signature_algorithm,
    certificate_signature,
    not_before,
    not_after
)
SELECT
    'CERT-EXPIRED-001',
    'CN=old-service.example.org',
    'old-service.example.org',
    ca_id,
    'SERVER',
    repeat('e', 64),
    'RSA',
    2048,
    'SHA256WITHRSA',
    decode('55667788', 'hex'),
    CURRENT_TIMESTAMP - INTERVAL '400 days',
    CURRENT_TIMESTAMP - INTERVAL '35 days'
FROM certificate_authorities
WHERE ca_name = 'Enterprise Issuing CA';

-- =========================================================
-- 22. REVOCATION EXAMPLE
-- =========================================================

INSERT INTO certificate_revocations (
    certificate_id,
    reason,
    revoked_by,
    remarks
)
SELECT
    certificate_id,
    'KEY_COMPROMISE',
    'security-administrator',
    'Private key exposure reported'
FROM certificates
WHERE serial_number = 'CERT-CLIENT-001';

-- =========================================================
-- 23. VALIDATION EXAMPLES
-- =========================================================

SELECT
    serial_number,
    subject,
    certificate_type,
    status,
    not_before,
    not_after
FROM certificates
ORDER BY issued_at DESC;

SELECT
    c.serial_number,
    c.subject,
    get_certificate_status(c.certificate_id) AS current_status
FROM certificates c
ORDER BY c.serial_number;

SELECT
    serial_number,
    validate_certificate_metadata(
        certificate_id,
        'enterprise-validation-service'
    ) AS validation_outcome
FROM certificates
ORDER BY serial_number;

-- =========================================================
-- 24. REVOCATION REPORT
-- =========================================================

SELECT
    c.serial_number,
    c.subject,
    r.reason,
    r.revoked_at,
    r.revoked_by
FROM certificate_revocations r
JOIN certificates c
    ON c.certificate_id = r.certificate_id
ORDER BY r.revoked_at DESC;

-- =========================================================
-- 25. CERTIFICATE EXPIRATION REPORT
-- =========================================================

SELECT
    serial_number,
    subject,
    not_after,
    ROUND(
        EXTRACT(EPOCH FROM (not_after - CURRENT_TIMESTAMP)) / 86400,
        2
    ) AS remaining_days
FROM certificates
WHERE status = 'ACTIVE'
  AND not_after < CURRENT_TIMESTAMP + INTERVAL '30 days'
ORDER BY not_after;

-- =========================================================
-- 26. CA ISSUANCE AGGREGATION
-- =========================================================

SELECT
    ca.ca_name,
    COUNT(c.certificate_id) AS issued_certificates,
    COUNT(*) FILTER (
        WHERE c.status = 'ACTIVE'
          AND c.not_after > CURRENT_TIMESTAMP
    ) AS active_certificates,
    COUNT(*) FILTER (
        WHERE c.status = 'REVOKED'
    ) AS revoked_certificates
FROM certificate_authorities ca
LEFT JOIN certificates c
    ON c.issuer_ca_id = ca.ca_id
GROUP BY ca.ca_id, ca.ca_name
ORDER BY issued_certificates DESC;

-- =========================================================
-- 27. CERTIFICATE PURPOSE REPORT
-- =========================================================

SELECT
    certificate_type,
    COUNT(*) AS total,
    COUNT(*) FILTER (
        WHERE status = 'ACTIVE'
    ) AS active,
    COUNT(*) FILTER (
        WHERE status = 'REVOKED'
    ) AS revoked
FROM certificates
GROUP BY certificate_type
ORDER BY certificate_type;

-- =========================================================
-- 28. CRL PUBLICATION
-- =========================================================

CALL publish_crl(
    (
        SELECT ca_id
        FROM certificate_authorities
        WHERE ca_name = 'Enterprise Issuing CA'
    ),
    decode('cafebabedeadbeef', 'hex'),
    24
);

SELECT
    crl_number,
    issuer_ca_id,
    this_update,
    next_update,
    revoked_count
FROM certificate_revocation_lists
ORDER BY crl_number DESC;

-- =========================================================
-- 29. OCSP-STYLE STATUS SNAPSHOT
-- =========================================================

INSERT INTO ocsp_responses (
    certificate_id,
    issuer_ca_id,
    status,
    this_update,
    next_update,
    response_signature,
    responder_name
)
SELECT
    c.certificate_id,
    c.issuer_ca_id,
    get_certificate_status(c.certificate_id),
    CURRENT_TIMESTAMP,
    CURRENT_TIMESTAMP + INTERVAL '5 minutes',
    decode('010203040506', 'hex'),
    'enterprise-ocsp-responder'
FROM certificates c
WHERE c.serial_number = 'CERT-SERVER-001';

SELECT
    c.serial_number,
    o.status,
    o.produced_at,
    o.next_update,
    o.responder_name
FROM ocsp_responses o
JOIN certificates c
    ON c.certificate_id = o.certificate_id
ORDER BY o.produced_at DESC;

-- =========================================================
-- 30. VALIDATION FAILURE REPORT
-- =========================================================

SELECT
    c.serial_number,
    c.subject,
    v.result,
    v.validator_name,
    v.validation_time,
    v.details
FROM certificate_validation_events v
JOIN certificates c
    ON c.certificate_id = v.certificate_id
WHERE v.result <> 'VALID'
ORDER BY v.validation_time DESC;

-- =========================================================
-- 31. TRUST STORE REPORT
-- =========================================================

SELECT
    ca.ca_name,
    ca.ca_type,
    t.trusted_by,
    t.purpose,
    t.enabled,
    t.valid_until
FROM trust_anchors t
JOIN certificate_authorities ca
    ON ca.ca_id = t.ca_id
ORDER BY ca.ca_name;

-- =========================================================
-- 32. CERTIFICATE INVENTORY VIEW
-- =========================================================

CREATE OR REPLACE VIEW certificate_inventory AS
SELECT
    c.certificate_id,
    c.serial_number,
    c.subject,
    c.certificate_type,
    ca.ca_name AS issuer_name,
    c.public_key_algorithm,
    c.key_size,
    c.signature_algorithm,
    c.status,
    c.not_before,
    c.not_after,
    CASE
        WHEN EXISTS (
            SELECT 1
            FROM certificate_revocations r
            WHERE r.certificate_id = c.certificate_id
        ) THEN TRUE
        ELSE FALSE
    END AS has_revocation_record
FROM certificates c
JOIN certificate_authorities ca
    ON ca.ca_id = c.issuer_ca_id;

SELECT * FROM certificate_inventory;

-- =========================================================
-- 33. AUDIT REPORT
-- =========================================================

SELECT
    audit_id,
    action,
    entity_type,
    entity_id,
    actor,
    event_time,
    details
FROM pki_audit_events
ORDER BY event_time DESC;

-- =========================================================
-- 34. FAILURE-CASE DEMONSTRATIONS
-- =========================================================

DO $$
BEGIN
    -- Duplicate serial numbers must be rejected.
    BEGIN
        INSERT INTO certificates (
            serial_number,
            subject,
            issuer_ca_id,
            certificate_type,
            public_key_fingerprint,
            public_key_algorithm,
            key_size,
            signature_algorithm,
            certificate_signature,
            not_before,
            not_after
        )
        SELECT
            'CERT-SERVER-001',
            'CN=duplicate.example.org',
            ca_id,
            'SERVER',
            repeat('f', 64),
            'RSA',
            2048,
            'SHA256WITHRSA',
            decode('abcdef', 'hex'),
            CURRENT_TIMESTAMP,
            CURRENT_TIMESTAMP + INTERVAL '1 year'
        FROM certificate_authorities
        WHERE ca_name = 'Enterprise Issuing CA';

        RAISE EXCEPTION 'Duplicate serial unexpectedly accepted';

    EXCEPTION
        WHEN unique_violation THEN
            RAISE NOTICE 'Expected failure: duplicate serial rejected';
    END;

    -- Invalid key size must be rejected.
    BEGIN
        INSERT INTO certificate_authorities (
            ca_name,
            ca_type,
            certificate_serial,
            public_key_fingerprint,
            public_key_algorithm,
            key_size,
            signature_algorithm,
            not_before,
            not_after
        )
        VALUES (
            'Invalid CA',
            'ROOT',
            'INVALID-CA-001',
            repeat('9', 64),
            'RSA',
            1024,
            'SHA256WITHRSA',
            CURRENT_TIMESTAMP,
            CURRENT_TIMESTAMP + INTERVAL '1 year'
        );

        RAISE EXCEPTION 'Weak key unexpectedly accepted';

    EXCEPTION
        WHEN check_violation THEN
            RAISE NOTICE 'Expected failure: weak key rejected';
    END;
END;
$$;

-- =========================================================
-- 35. TRANSACTIONAL REVOCATION EXAMPLE
-- =========================================================

SAVEPOINT before_transactional_revocation;

DO $$
DECLARE
    target_id BIGINT;
BEGIN
    SELECT certificate_id
    INTO target_id
    FROM certificates
    WHERE serial_number = 'CERT-SERVER-001';

    IF target_id IS NULL THEN
        RAISE EXCEPTION 'Target certificate not found';
    END IF;

    IF EXISTS (
        SELECT 1
        FROM certificate_revocations
        WHERE certificate_id = target_id
    ) THEN
        RAISE NOTICE 'Target certificate is already revoked';
    ELSE
        INSERT INTO certificate_revocations (
            certificate_id,
            reason,
            revoked_by,
            remarks
        )
        VALUES (
            target_id,
            'SUPERSEDED',
            'security-administrator',
            'Demonstration transactional revocation'
        );
    END IF;
END;
$$;

-- Keep all valid sample data and the revocation operation.
RELEASE SAVEPOINT before_transactional_revocation;

COMMIT;

-- =========================================================
-- 36. FINAL DATABASE HEALTH REPORT
-- =========================================================

SELECT
    (SELECT COUNT(*) FROM certificate_authorities)
        AS total_cas,
    (SELECT COUNT(*) FROM certificates)
        AS total_certificates,
    (SELECT COUNT(*) FROM certificate_revocations)
        AS revoked_certificates,
    (SELECT COUNT(*) FROM trust_anchors WHERE enabled)
        AS enabled_trust_anchors,
    (SELECT COUNT(*) FROM certificate_validation_events)
        AS validation_events,
    (SELECT COUNT(*) FROM pki_audit_events)
        AS audit_events;
