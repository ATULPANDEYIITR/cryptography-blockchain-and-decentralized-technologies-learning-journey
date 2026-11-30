/*
================================================================
CERTIFICATE AUTHORITIES IN CRYPTOGRAPHY AND BLOCKCHAIN
================================================================

PostgreSQL 15+

Database capabilities:
- Public Key Infrastructure (PKI) data model
- Root and intermediate Certificate Authorities
- Certificate issuance
- Certificate serial-number management
- Certificate fingerprints
- Certificate chains
- Certificate ownership
- Certificate status and revocation
- Digital signature metadata
- Certificate validation records
- Trust-store registration
- Blockchain-style fingerprint anchoring
- Hash-linked ledger
- Issuance and revocation auditing
- Approval and policy controls
- Trust evaluation
- Reporting and aggregation

IMPORTANT SECURITY DISTINCTIONS:

1. PostgreSQL stores public certificate information and metadata.
2. Private signing keys must remain outside the database in
   an HSM, secure key-management service, or protected system.
3. This database models blockchain anchoring. It does not
   implement decentralized consensus or transaction finality.
4. The ledger stores SHA-256 fingerprints, not private keys.
5. Real X.509 signature and certificate-path verification
   must be performed by a standards-compliant cryptographic
   implementation.
6. SQL eligibility decisions are governance checks, not
   replacements for cryptographic certificate verification.

The script creates an isolated schema and sample workflow.
================================================================
*/

BEGIN;

DROP SCHEMA IF EXISTS certificate_governance CASCADE;

CREATE SCHEMA certificate_governance;

SET search_path TO certificate_governance, public;

-- ============================================================
-- 1. ENUMERATED DOMAIN TYPES
-- ============================================================

CREATE TYPE authority_type AS ENUM (
    'ROOT',
    'INTERMEDIATE'
);

CREATE TYPE certificate_type AS ENUM (
    'ROOT_CA',
    'INTERMEDIATE_CA',
    'END_ENTITY'
);

CREATE TYPE certificate_status AS ENUM (
    'PENDING',
    'VALID',
    'REVOKED',
    'EXPIRED',
    'SUSPENDED'
);

CREATE TYPE revocation_reason AS ENUM (
    'KEY_COMPROMISE',
    'CA_COMPROMISE',
    'SUPERSEDED',
    'CESSATION_OF_OPERATION',
    'AFFILIATION_CHANGED',
    'PRIVILEGE_WITHDRAWN'
);

CREATE TYPE validation_result AS ENUM (
    'TRUSTED',
    'UNTRUSTED',
    'REVOKED',
    'EXPIRED',
    'INVALID_SIGNATURE',
    'INVALID_CHAIN',
    'UNANCHORED'
);

CREATE TYPE ledger_status AS ENUM (
    'PENDING',
    'ANCHORED',
    'REJECTED'
);

-- ============================================================
-- 2. ORGANIZATIONS AND USERS
-- ============================================================

CREATE TABLE organizations (
    organization_id BIGINT GENERATED ALWAYS AS IDENTITY
        PRIMARY KEY,

    organization_name VARCHAR(200) NOT NULL UNIQUE,

    organization_type VARCHAR(50) NOT NULL,

    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),

    CONSTRAINT organization_name_not_empty
        CHECK (LENGTH(TRIM(organization_name)) > 0)
);

CREATE TABLE system_users (
    user_id BIGINT GENERATED ALWAYS AS IDENTITY
        PRIMARY KEY,

    organization_id BIGINT NOT NULL
        REFERENCES organizations(organization_id),

    username VARCHAR(100) NOT NULL UNIQUE,

    email VARCHAR(255) NOT NULL UNIQUE,

    is_active BOOLEAN NOT NULL DEFAULT TRUE,

    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- ============================================================
-- 3. CERTIFICATE AUTHORITIES
-- ============================================================

CREATE TABLE certificate_authorities (
    ca_id BIGINT GENERATED ALWAYS AS IDENTITY
        PRIMARY KEY,

    organization_id BIGINT NOT NULL
        REFERENCES organizations(organization_id),

    parent_ca_id BIGINT
        REFERENCES certificate_authorities(ca_id),

    ca_name VARCHAR(200) NOT NULL UNIQUE,

    authority_type authority_type NOT NULL,

    public_key_fingerprint CHAR(64) NOT NULL UNIQUE,

    public_key_algorithm VARCHAR(30) NOT NULL,

    signature_algorithm VARCHAR(50) NOT NULL,

    is_active BOOLEAN NOT NULL DEFAULT TRUE,

    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),

    CONSTRAINT valid_ca_parent
        CHECK (
            (authority_type = 'ROOT' AND parent_ca_id IS NULL)
            OR
            (authority_type = 'INTERMEDIATE'
             AND parent_ca_id IS NOT NULL)
        ),

    CONSTRAINT valid_ca_fingerprint
        CHECK (
            public_key_fingerprint ~ '^[a-f0-9]{64}$'
        )
);

CREATE INDEX idx_ca_parent
ON certificate_authorities(parent_ca_id);

CREATE INDEX idx_ca_organization
ON certificate_authorities(organization_id);

-- ============================================================
-- 4. CERTIFICATES
-- ============================================================

CREATE TABLE certificates (
    certificate_id BIGINT GENERATED ALWAYS AS IDENTITY
        PRIMARY KEY,

    ca_id BIGINT NOT NULL
        REFERENCES certificate_authorities(ca_id),

    serial_number VARCHAR(100) NOT NULL,

    subject_common_name VARCHAR(255) NOT NULL,

    subject_organization VARCHAR(200),

    subject_public_key TEXT NOT NULL,

    subject_key_fingerprint CHAR(64) NOT NULL,

    issuer_name VARCHAR(200) NOT NULL,

    issuer_fingerprint CHAR(64) NOT NULL,

    certificate_type certificate_type NOT NULL,

    signature_algorithm VARCHAR(50) NOT NULL,

    certificate_fingerprint CHAR(64) NOT NULL UNIQUE,

    certificate_status certificate_status NOT NULL
        DEFAULT 'PENDING',

    issued_at TIMESTAMPTZ NOT NULL,

    expires_at TIMESTAMPTZ NOT NULL,

    signature_value TEXT NOT NULL,

    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),

    CONSTRAINT unique_ca_serial
        UNIQUE(ca_id, serial_number),

    CONSTRAINT valid_certificate_lifetime
        CHECK (expires_at > issued_at),

    CONSTRAINT valid_certificate_fingerprint
        CHECK (
            certificate_fingerprint ~ '^[a-f0-9]{64}$'
        ),

    CONSTRAINT valid_subject_fingerprint
        CHECK (
            subject_key_fingerprint ~ '^[a-f0-9]{64}$'
        ),

    CONSTRAINT valid_issuer_fingerprint
        CHECK (
            issuer_fingerprint ~ '^[a-f0-9]{64}$'
        ),

    CONSTRAINT valid_serial_number
        CHECK (LENGTH(TRIM(serial_number)) > 0),

    CONSTRAINT valid_subject_name
        CHECK (LENGTH(TRIM(subject_common_name)) > 0)
);

CREATE INDEX idx_certificate_ca
ON certificates(ca_id);

CREATE INDEX idx_certificate_subject
ON certificates(subject_common_name);

CREATE INDEX idx_certificate_status
ON certificates(certificate_status);

CREATE INDEX idx_certificate_expiry
ON certificates(expires_at);

CREATE INDEX idx_certificate_fingerprint
ON certificates(certificate_fingerprint);

CREATE INDEX idx_certificate_issuer
ON certificates(issuer_fingerprint);

-- ============================================================
-- 5. CERTIFICATE CHAIN RELATIONSHIPS
-- ============================================================

CREATE TABLE certificate_chain (
    chain_id BIGINT GENERATED ALWAYS AS IDENTITY
        PRIMARY KEY,

    child_certificate_id BIGINT NOT NULL
        REFERENCES certificates(certificate_id),

    issuer_certificate_id BIGINT NOT NULL
        REFERENCES certificates(certificate_id),

    chain_position INTEGER NOT NULL,

    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),

    CONSTRAINT unique_child_issuer
        UNIQUE(child_certificate_id, issuer_certificate_id),

    CONSTRAINT unique_chain_position
        UNIQUE(child_certificate_id, chain_position),

    CONSTRAINT valid_chain_position
        CHECK (chain_position >= 1),

    CONSTRAINT no_self_issued_relationship
        CHECK (child_certificate_id <> issuer_certificate_id)
);

CREATE INDEX idx_chain_issuer
ON certificate_chain(issuer_certificate_id);

-- ============================================================
-- 6. CERTIFICATE ISSUANCE REQUESTS
-- ============================================================

CREATE TABLE issuance_requests (
    request_id BIGINT GENERATED ALWAYS AS IDENTITY
        PRIMARY KEY,

    requested_by BIGINT NOT NULL
        REFERENCES system_users(user_id),

    ca_id BIGINT NOT NULL
        REFERENCES certificate_authorities(ca_id),

    subject_common_name VARCHAR(255) NOT NULL,

    requested_key_fingerprint CHAR(64) NOT NULL,

    requested_validity_days INTEGER NOT NULL,

    approved BOOLEAN NOT NULL DEFAULT FALSE,

    processed BOOLEAN NOT NULL DEFAULT FALSE,

    request_reason TEXT NOT NULL,

    requested_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),

    CONSTRAINT valid_requested_lifetime
        CHECK (
            requested_validity_days BETWEEN 1 AND 397
        ),

    CONSTRAINT valid_request_fingerprint
        CHECK (
            requested_key_fingerprint ~ '^[a-f0-9]{64}$'
        )
);

CREATE INDEX idx_issuance_pending
ON issuance_requests(requested_at)
WHERE processed = FALSE;

-- ============================================================
-- 7. ISSUANCE APPROVALS
-- ============================================================

CREATE TABLE issuance_approvals (
    approval_id BIGINT GENERATED ALWAYS AS IDENTITY
        PRIMARY KEY,

    request_id BIGINT NOT NULL
        REFERENCES issuance_requests(request_id),

    reviewer_id BIGINT NOT NULL
        REFERENCES system_users(user_id),

    approved BOOLEAN NOT NULL,

    decision_reason TEXT NOT NULL,

    decided_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),

    CONSTRAINT unique_request_reviewer
        UNIQUE(request_id, reviewer_id)
);

CREATE INDEX idx_approval_request
ON issuance_approvals(request_id);

-- ============================================================
-- 8. CERTIFICATE REVOCATION
-- ============================================================

CREATE TABLE certificate_revocations (
    revocation_id BIGINT GENERATED ALWAYS AS IDENTITY
        PRIMARY KEY,

    certificate_id BIGINT NOT NULL UNIQUE
        REFERENCES certificates(certificate_id),

    revoked_by BIGINT NOT NULL
        REFERENCES system_users(user_id),

    reason revocation_reason NOT NULL,

    revocation_details TEXT NOT NULL,

    revoked_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX idx_revocation_date
ON certificate_revocations(revoked_at DESC);

-- ============================================================
-- 9. TRUST STORES
-- ============================================================

CREATE TABLE trust_stores (
    trust_store_id BIGINT GENERATED ALWAYS AS IDENTITY
        PRIMARY KEY,

    organization_id BIGINT NOT NULL
        REFERENCES organizations(organization_id),

    store_name VARCHAR(200) NOT NULL,

    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),

    CONSTRAINT unique_organization_store
        UNIQUE(organization_id, store_name)
);

CREATE TABLE trusted_authorities (
    trust_store_id BIGINT NOT NULL
        REFERENCES trust_stores(trust_store_id),

    ca_id BIGINT NOT NULL
        REFERENCES certificate_authorities(ca_id),

    added_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),

    PRIMARY KEY(trust_store_id, ca_id)
);

-- ============================================================
-- 10. CERTIFICATE VALIDATION RECORDS
-- ============================================================

CREATE TABLE certificate_validations (
    validation_id BIGINT GENERATED ALWAYS AS IDENTITY
        PRIMARY KEY,

    certificate_id BIGINT NOT NULL
        REFERENCES certificates(certificate_id),

    trust_store_id BIGINT NOT NULL
        REFERENCES trust_stores(trust_store_id),

    result validation_result NOT NULL,

    signature_verified BOOLEAN NOT NULL,

    chain_verified BOOLEAN NOT NULL,

    revocation_checked BOOLEAN NOT NULL,

    expiration_checked BOOLEAN NOT NULL,

    blockchain_anchored BOOLEAN NOT NULL,

    validation_details TEXT NOT NULL,

    validated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX idx_validation_result
ON certificate_validations(result);

CREATE INDEX idx_validation_certificate_date
ON certificate_validations(certificate_id, validated_at DESC);

-- ============================================================
-- 11. BLOCKCHAIN ANCHORING
-- ============================================================

CREATE TABLE blockchain_networks (
    network_id BIGINT GENERATED ALWAYS AS IDENTITY
        PRIMARY KEY,

    network_name VARCHAR(150) NOT NULL UNIQUE,

    network_type VARCHAR(50) NOT NULL,

    chain_identifier VARCHAR(100) NOT NULL,

    is_active BOOLEAN NOT NULL DEFAULT TRUE,

    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE blockchain_blocks (
    block_id BIGINT GENERATED ALWAYS AS IDENTITY
        PRIMARY KEY,

    network_id BIGINT NOT NULL
        REFERENCES blockchain_networks(network_id),

    block_height BIGINT NOT NULL,

    block_timestamp TIMESTAMPTZ NOT NULL,

    previous_block_hash CHAR(64) NOT NULL,

    block_hash CHAR(64) NOT NULL,

    transaction_reference VARCHAR(200) NOT NULL,

    CONSTRAINT unique_network_height
        UNIQUE(network_id, block_height),

    CONSTRAINT unique_network_block_hash
        UNIQUE(network_id, block_hash),

    CONSTRAINT valid_block_hash
        CHECK (block_hash ~ '^[a-f0-9]{64}$')
);

CREATE TABLE certificate_anchors (
    anchor_id BIGINT GENERATED ALWAYS AS IDENTITY
        PRIMARY KEY,

    certificate_id BIGINT NOT NULL
        REFERENCES certificates(certificate_id),

    network_id BIGINT NOT NULL
        REFERENCES blockchain_networks(network_id),

    block_id BIGINT
        REFERENCES blockchain_blocks(block_id),

    certificate_fingerprint CHAR(64) NOT NULL,

    transaction_reference VARCHAR(200),

    anchor_status ledger_status NOT NULL DEFAULT 'PENDING',

    anchored_at TIMESTAMPTZ,

    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),

    CONSTRAINT unique_certificate_network
        UNIQUE(certificate_id, network_id),

    CONSTRAINT valid_anchor_fingerprint
        CHECK (
            certificate_fingerprint ~ '^[a-f0-9]{64}$'
        )
);

CREATE INDEX idx_anchor_status
ON certificate_anchors(anchor_status);

CREATE INDEX idx_anchor_fingerprint
ON certificate_anchors(certificate_fingerprint);

-- ============================================================
-- 12. APPEND-ONLY LEDGER AUDIT
-- ============================================================

CREATE TABLE ledger_audit (
    audit_id BIGINT GENERATED ALWAYS AS IDENTITY
        PRIMARY KEY,

    network_id BIGINT NOT NULL
        REFERENCES blockchain_networks(network_id),

    event_type VARCHAR(50) NOT NULL,

    event_reference VARCHAR(200) NOT NULL,

    event_payload JSONB NOT NULL,

    previous_audit_hash CHAR(64) NOT NULL,

    audit_hash CHAR(64) NOT NULL,

    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),

    CONSTRAINT valid_audit_hash
        CHECK (audit_hash ~ '^[a-f0-9]{64}$')
);

CREATE INDEX idx_audit_network
ON ledger_audit(network_id, audit_id);

CREATE INDEX idx_audit_event
ON ledger_audit(event_type, created_at DESC);

-- ============================================================
-- 13. AUDIT HASH GENERATION
-- ============================================================

CREATE FUNCTION calculate_audit_hash(
    p_network_id BIGINT,
    p_event_type VARCHAR,
    p_event_reference VARCHAR,
    p_event_payload JSONB,
    p_previous_hash CHAR(64)
)
RETURNS CHAR(64)
LANGUAGE SQL
IMMUTABLE
AS $$
    SELECT encode(
        sha256(
            convert_to(
                p_network_id::TEXT || '|' ||
                p_event_type || '|' ||
                p_event_reference || '|' ||
                p_event_payload::TEXT || '|' ||
                p_previous_hash,
                'UTF8'
            )
        ),
        'hex'
    )::CHAR(64);
$$;

-- ============================================================
-- 14. APPEND-ONLY AUDIT INSERTION
-- ============================================================

CREATE FUNCTION append_ledger_audit(
    p_network_id BIGINT,
    p_event_type VARCHAR,
    p_event_reference VARCHAR,
    p_event_payload JSONB
)
RETURNS BIGINT
LANGUAGE plpgsql
AS $$
DECLARE
    v_previous_hash CHAR(64);
    v_new_hash CHAR(64);
    v_audit_id BIGINT;
BEGIN

    -- Serialize ledger writes for each network.
    PERFORM pg_advisory_xact_lock(p_network_id);

    SELECT audit_hash
    INTO v_previous_hash
    FROM ledger_audit
    WHERE network_id = p_network_id
    ORDER BY audit_id DESC
    LIMIT 1;

    IF v_previous_hash IS NULL THEN
        v_previous_hash := REPEAT('0', 64)::CHAR(64);
    END IF;

    v_new_hash := calculate_audit_hash(
        p_network_id,
        p_event_type,
        p_event_reference,
        p_event_payload,
        v_previous_hash
    );

    INSERT INTO ledger_audit (
        network_id,
        event_type,
        event_reference,
        event_payload,
        previous_audit_hash,
        audit_hash
    )
    VALUES (
        p_network_id,
        p_event_type,
        p_event_reference,
        p_event_payload,
        v_previous_hash,
        v_new_hash
    )
    RETURNING audit_id INTO v_audit_id;

    RETURN v_audit_id;
END;
$$;

-- Prevent modification or deletion of audit records.
CREATE FUNCTION prevent_audit_mutation()
RETURNS TRIGGER
LANGUAGE plpgsql
AS $$
BEGIN
    RAISE EXCEPTION
        'Ledger audit records cannot be updated or deleted.';
END;
$$;

CREATE TRIGGER trg_audit_immutable
BEFORE UPDATE OR DELETE ON ledger_audit
FOR EACH ROW
EXECUTE FUNCTION prevent_audit_mutation();

-- ============================================================
-- 15. CERTIFICATE STATUS AUTOMATION
-- ============================================================

CREATE FUNCTION update_certificate_status()
RETURNS TRIGGER
LANGUAGE plpgsql
AS $$
BEGIN

    UPDATE certificates
    SET certificate_status = 'REVOKED'
    WHERE certificate_id = NEW.certificate_id;

    RETURN NEW;
END;
$$;

CREATE TRIGGER trg_certificate_revocation
AFTER INSERT ON certificate_revocations
FOR EACH ROW
EXECUTE FUNCTION update_certificate_status();

-- ============================================================
-- 16. ISSUANCE VALIDATION FUNCTION
-- ============================================================

CREATE FUNCTION validate_issuance_request(
    p_request_id BIGINT
)
RETURNS TABLE (
    eligible BOOLEAN,
    explanation TEXT
)
LANGUAGE plpgsql
AS $$
DECLARE
    v_request issuance_requests%ROWTYPE;
    v_ca certificate_authorities%ROWTYPE;
    v_approvals INTEGER;
    v_rejections INTEGER;
BEGIN

    SELECT *
    INTO v_request
    FROM issuance_requests
    WHERE request_id = p_request_id;

    IF NOT FOUND THEN
        RETURN QUERY
        SELECT FALSE, 'Issuance request does not exist.';
        RETURN;
    END IF;

    SELECT *
    INTO v_ca
    FROM certificate_authorities
    WHERE ca_id = v_request.ca_id;

    IF NOT FOUND OR NOT v_ca.is_active THEN
        RETURN QUERY
        SELECT FALSE, 'Issuing authority is unavailable.';
        RETURN;
    END IF;

    IF v_request.processed THEN
        RETURN QUERY
        SELECT FALSE, 'Request has already been processed.';
        RETURN;
    END IF;

    IF NOT v_request.approved THEN
        RETURN QUERY
        SELECT FALSE, 'Issuance request is not approved.';
        RETURN;
    END IF;

    SELECT
        COUNT(*) FILTER (WHERE approved = TRUE),
        COUNT(*) FILTER (WHERE approved = FALSE)
    INTO v_approvals, v_rejections
    FROM issuance_approvals
    WHERE request_id = p_request_id;

    IF v_rejections > 0 THEN
        RETURN QUERY
        SELECT FALSE, 'An approval reviewer rejected the request.';
        RETURN;
    END IF;

    IF v_approvals < 2 THEN
        RETURN QUERY
        SELECT FALSE, 'Two independent approvals are required.';
        RETURN;
    END IF;

    IF v_request.requested_validity_days > 397 THEN
        RETURN QUERY
        SELECT FALSE, 'Requested lifetime exceeds policy.';
        RETURN;
    END IF;

    RETURN QUERY
    SELECT TRUE, 'Issuance requirements satisfied.';
END;
$$;

-- ============================================================
-- 17. CERTIFICATE REVOCATION PROCEDURE
-- ============================================================

CREATE PROCEDURE revoke_certificate(
    p_certificate_id BIGINT,
    p_revoked_by BIGINT,
    p_reason revocation_reason,
    p_details TEXT
)
LANGUAGE plpgsql
AS $$
BEGIN

    IF NOT EXISTS (
        SELECT 1
        FROM certificates
        WHERE certificate_id = p_certificate_id
    ) THEN
        RAISE EXCEPTION 'Certificate does not exist.';
    END IF;

    IF EXISTS (
        SELECT 1
        FROM certificate_revocations
        WHERE certificate_id = p_certificate_id
    ) THEN
        RAISE EXCEPTION 'Certificate is already revoked.';
    END IF;

    IF LENGTH(TRIM(p_details)) = 0 THEN
        RAISE EXCEPTION 'Revocation details are required.';
    END IF;

    INSERT INTO certificate_revocations (
        certificate_id,
        revoked_by,
        reason,
        revocation_details
    )
    VALUES (
        p_certificate_id,
        p_revoked_by,
        p_reason,
        p_details
    );

    -- The trigger updates certificate status.
END;
$$;

-- ============================================================
-- 18. CERTIFICATE ELIGIBILITY VIEW
-- ============================================================

CREATE VIEW certificate_eligibility AS
SELECT
    c.certificate_id,
    c.serial_number,
    c.subject_common_name,
    c.issuer_name,
    c.certificate_fingerprint,
    c.certificate_status,
    c.issued_at,
    c.expires_at,

    CASE
        WHEN EXISTS (
            SELECT 1
            FROM certificate_revocations r
            WHERE r.certificate_id = c.certificate_id
        )
        THEN 'REVOKED'

        WHEN c.expires_at <= NOW()
        THEN 'EXPIRED'

        WHEN c.certificate_status = 'SUSPENDED'
        THEN 'SUSPENDED'

        WHEN c.certificate_status = 'VALID'
        THEN 'VALID'

        ELSE 'NOT_ELIGIBLE'
    END AS effective_status

FROM certificates c;

-- ============================================================
-- 19. BLOCKCHAIN ANCHOR ELIGIBILITY VIEW
-- ============================================================

CREATE VIEW certificate_anchor_report AS
SELECT
    c.certificate_id,
    c.subject_common_name,
    c.certificate_fingerprint,

    a.anchor_id,
    a.anchor_status,

    n.network_name,

    b.block_height,
    b.block_hash,
    b.transaction_reference,

    CASE
        WHEN a.anchor_status = 'ANCHORED'
             AND b.block_id IS NOT NULL
        THEN TRUE
        ELSE FALSE
    END AS is_anchored

FROM certificates c

LEFT JOIN certificate_anchors a
    ON a.certificate_id = c.certificate_id

LEFT JOIN blockchain_networks n
    ON n.network_id = a.network_id

LEFT JOIN blockchain_blocks b
    ON b.block_id = a.block_id;

-- ============================================================
-- 20. SAMPLE ORGANIZATIONS
-- ============================================================

INSERT INTO organizations (
    organization_name,
    organization_type
)
VALUES
(
    'National Research Institute',
    'RESEARCH'
),
(
    'Enterprise Financial Services',
    'ENTERPRISE'
);

INSERT INTO system_users (
    organization_id,
    username,
    email
)
SELECT
    organization_id,
    'admin_' || organization_id,
    'admin' || organization_id || '@example.org'
FROM organizations;

INSERT INTO system_users (
    organization_id,
    username,
    email
)
SELECT
    organization_id,
    'reviewer_' || organization_id,
    'reviewer' || organization_id || '@example.org'
FROM organizations;

INSERT INTO system_users (
    organization_id,
    username,
    email
)
SELECT
    organization_id,
    'security_' || organization_id,
    'security' || organization_id || '@example.org'
FROM organizations;

-- ============================================================
-- 21. ROOT AND INTERMEDIATE AUTHORITIES
-- ============================================================

INSERT INTO certificate_authorities (
    organization_id,
    parent_ca_id,
    ca_name,
    authority_type,
    public_key_fingerprint,
    public_key_algorithm,
    signature_algorithm
)
SELECT
    organization_id,
    NULL,
    'National Research Root CA',
    'ROOT',
    REPEAT('a', 64),
    'ECDSA-P256',
    'ECDSA-SHA256'
FROM organizations
WHERE organization_name = 'National Research Institute';

INSERT INTO certificate_authorities (
    organization_id,
    parent_ca_id,
    ca_name,
    authority_type,
    public_key_fingerprint,
    public_key_algorithm,
    signature_algorithm
)
SELECT
    organization_id,
    (
        SELECT ca_id
        FROM certificate_authorities
        WHERE ca_name = 'National Research Root CA'
    ),
    'Research Issuing CA',
    'INTERMEDIATE',
    REPEAT('b', 64),
    'ECDSA-P256',
    'ECDSA-SHA256'
FROM organizations
WHERE organization_name = 'National Research Institute';

-- ============================================================
-- 22. TRUST STORE
-- ============================================================

INSERT INTO trust_stores (
    organization_id,
    store_name
)
SELECT
    organization_id,
    'Research Production Trust Store'
FROM organizations
WHERE organization_name = 'National Research Institute';

INSERT INTO trusted_authorities (
    trust_store_id,
    ca_id
)
SELECT
    ts.trust_store_id,
    ca.ca_id
FROM trust_stores ts
JOIN certificate_authorities ca
    ON ca.ca_name = 'National Research Root CA';

-- ============================================================
-- 23. BLOCKCHAIN NETWORK
-- ============================================================

INSERT INTO blockchain_networks (
    network_name,
    network_type,
    chain_identifier
)
VALUES
(
    'Research Permissioned Ledger',
    'PERMISSIONED',
    'research-chain-001'
);

-- ============================================================
-- 24. CERTIFICATE RECORDS
-- ============================================================

INSERT INTO certificates (
    ca_id,
    serial_number,
    subject_common_name,
    subject_organization,
    subject_public_key,
    subject_key_fingerprint,
    issuer_name,
    issuer_fingerprint,
    certificate_type,
    signature_algorithm,
    certificate_fingerprint,
    certificate_status,
    issued_at,
    expires_at,
    signature_value
)
SELECT
    ca_id,
    'SERIAL-1001',
    'api.research.example',
    'National Research Institute',
    'PUBLIC-KEY-API-1001',
    REPEAT('c', 64),
    'Research Issuing CA',
    REPEAT('b', 64),
    'END_ENTITY',
    'ECDSA-SHA256',
    REPEAT('d', 64),
    'VALID',
    NOW() - INTERVAL '5 days',
    NOW() + INTERVAL '85 days',
    'SIMULATED-SIGNATURE-1001'
FROM certificate_authorities
WHERE ca_name = 'Research Issuing CA';

INSERT INTO certificates (
    ca_id,
    serial_number,
    subject_common_name,
    subject_organization,
    subject_public_key,
    subject_key_fingerprint,
    issuer_name,
    issuer_fingerprint,
    certificate_type,
    signature_algorithm,
    certificate_fingerprint,
    certificate_status,
    issued_at,
    expires_at,
    signature_value
)
SELECT
    ca_id,
    'SERIAL-1002',
    'expired.research.example',
    'National Research Institute',
    'PUBLIC-KEY-1002',
    REPEAT('e', 64),
    'Research Issuing CA',
    REPEAT('b', 64),
    'END_ENTITY',
    'ECDSA-SHA256',
    REPEAT('f', 64),
    'VALID',
    NOW() - INTERVAL '400 days',
    NOW() - INTERVAL '35 days',
    'SIMULATED-SIGNATURE-1002'
FROM certificate_authorities
WHERE ca_name = 'Research Issuing CA';

INSERT INTO certificates (
    ca_id,
    serial_number,
    subject_common_name,
    subject_organization,
    subject_public_key,
    subject_key_fingerprint,
    issuer_name,
    issuer_fingerprint,
    certificate_type,
    signature_algorithm,
    certificate_fingerprint,
    certificate_status,
    issued_at,
    expires_at,
    signature_value
)
SELECT
    ca_id,
    'SERIAL-1003',
    'compromised.research.example',
    'National Research Institute',
    'PUBLIC-KEY-1003',
    REPEAT('1', 64),
    'Research Issuing CA',
    REPEAT('b', 64),
    'END_ENTITY',
    'ECDSA-SHA256',
    REPEAT('2', 64),
    'VALID',
    NOW() - INTERVAL '2 days',
    NOW() + INTERVAL '88 days',
    'SIMULATED-SIGNATURE-1003'
FROM certificate_authorities
WHERE ca_name = 'Research Issuing CA';

-- ============================================================
-- 25. CERTIFICATE CHAIN
-- ============================================================

INSERT INTO certificate_chain (
    child_certificate_id,
    issuer_certificate_id,
    chain_position
)
SELECT
    child.certificate_id,
    parent.certificate_id,
    1
FROM certificates child
CROSS JOIN certificates parent
WHERE child.serial_number = 'SERIAL-1001'
  AND parent.certificate_type = 'INTERMEDIATE_CA';

-- ============================================================
-- 26. ISSUANCE WORKFLOW
-- ============================================================

INSERT INTO issuance_requests (
    requested_by,
    ca_id,
    subject_common_name,
    requested_key_fingerprint,
    requested_validity_days,
    approved,
    request_reason
)
SELECT
    (
        SELECT user_id
        FROM system_users
        WHERE username = 'admin_1'
    ),
    ca_id,
    'new-service.research.example',
    REPEAT('3', 64),
    90,
    TRUE,
    'New application service identity'
FROM certificate_authorities
WHERE ca_name = 'Research Issuing CA';

INSERT INTO issuance_approvals (
    request_id,
    reviewer_id,
    approved,
    decision_reason
)
SELECT
    r.request_id,
    u.user_id,
    TRUE,
    'Security policy review passed'
FROM issuance_requests r
JOIN system_users u
    ON u.username = 'reviewer_1';

INSERT INTO issuance_approvals (
    request_id,
    reviewer_id,
    approved,
    decision_reason
)
SELECT
    r.request_id,
    u.user_id,
    TRUE,
    'Independent authorization approved'
FROM issuance_requests r
JOIN system_users u
    ON u.username = 'security_1';

-- ============================================================
-- 27. BLOCKCHAIN BLOCKS AND CERTIFICATE ANCHORS
-- ============================================================

INSERT INTO blockchain_blocks (
    network_id,
    block_height,
    block_timestamp,
    previous_block_hash,
    block_hash,
    transaction_reference
)
SELECT
    network_id,
    1,
    NOW(),
    REPEAT('0', 64),
    REPEAT('4', 64),
    'TX-CERTIFICATE-1001'
FROM blockchain_networks
WHERE network_name = 'Research Permissioned Ledger';

INSERT INTO certificate_anchors (
    certificate_id,
    network_id,
    block_id,
    certificate_fingerprint,
    transaction_reference,
    anchor_status,
    anchored_at
)
SELECT
    c.certificate_id,
    n.network_id,
    b.block_id,
    c.certificate_fingerprint,
    'TX-CERTIFICATE-1001',
    'ANCHORED',
    NOW()
FROM certificates c
CROSS JOIN blockchain_networks n
JOIN blockchain_blocks b
    ON b.network_id = n.network_id
WHERE c.serial_number = 'SERIAL-1001'
  AND n.network_name = 'Research Permissioned Ledger';

-- ============================================================
-- 28. VALIDATION RECORDS
-- ============================================================

INSERT INTO certificate_validations (
    certificate_id,
    trust_store_id,
    result,
    signature_verified,
    chain_verified,
    revocation_checked,
    expiration_checked,
    blockchain_anchored,
    validation_details
)
SELECT
    c.certificate_id,
    ts.trust_store_id,
    'TRUSTED',
    TRUE,
    TRUE,
    TRUE,
    TRUE,
    TRUE,
    'Illustrative successful validation. Cryptographic checks '
    'must be performed by an external PKI implementation.'
FROM certificates c
CROSS JOIN trust_stores ts
WHERE c.serial_number = 'SERIAL-1001';

INSERT INTO certificate_validations (
    certificate_id,
    trust_store_id,
    result,
    signature_verified,
    chain_verified,
    revocation_checked,
    expiration_checked,
    blockchain_anchored,
    validation_details
)
SELECT
    c.certificate_id,
    ts.trust_store_id,
    'EXPIRED',
    TRUE,
    TRUE,
    TRUE,
    TRUE,
    FALSE,
    'Certificate lifetime has elapsed.'
FROM certificates c
CROSS JOIN trust_stores ts
WHERE c.serial_number = 'SERIAL-1002';

-- ============================================================
-- 29. REVOCATION TRANSACTION
-- ============================================================

DO $$
DECLARE
    v_certificate_id BIGINT;
    v_user_id BIGINT;
BEGIN

    SELECT certificate_id
    INTO v_certificate_id
    FROM certificates
    WHERE serial_number = 'SERIAL-1003';

    SELECT user_id
    INTO v_user_id
    FROM system_users
    WHERE username = 'security_1';

    CALL revoke_certificate(
        v_certificate_id,
        v_user_id,
        'KEY_COMPROMISE',
        'Private key compromise reported by security operations.'
    );

END;
$$;

-- ============================================================
-- 30. AUDIT EVENTS
-- ============================================================

SELECT append_ledger_audit(
    n.network_id,
    'CERTIFICATE_ANCHORED',
    'SERIAL-1001',
    jsonb_build_object(
        'certificate_fingerprint', REPEAT('d', 64),
        'subject', 'api.research.example'
    )
)
FROM blockchain_networks n
WHERE n.network_name = 'Research Permissioned Ledger';

SELECT append_ledger_audit(
    n.network_id,
    'CERTIFICATE_REVOKED',
    'SERIAL-1003',
    jsonb_build_object(
        'reason', 'KEY_COMPROMISE',
        'serial', 'SERIAL-1003'
    )
)
FROM blockchain_networks n
WHERE n.network_name = 'Research Permissioned Ledger';

-- ============================================================
-- 31. CERTIFICATE RETRIEVAL
-- ============================================================

SELECT
    certificate_id,
    serial_number,
    subject_common_name,
    issuer_name,
    certificate_status,
    issued_at,
    expires_at
FROM certificates
ORDER BY certificate_id;

-- ============================================================
-- 32. EFFECTIVE CERTIFICATE ELIGIBILITY
-- ============================================================

SELECT
    serial_number,
    subject_common_name,
    effective_status
FROM certificate_eligibility
ORDER BY serial_number;

-- ============================================================
-- 33. ISSUANCE REQUEST VALIDATION
-- ============================================================

SELECT
    r.request_id,
    v.eligible,
    v.explanation
FROM issuance_requests r
CROSS JOIN LATERAL
    validate_issuance_request(r.request_id) v;

-- ============================================================
-- 34. CERTIFICATE ANCHOR REPORT
-- ============================================================

SELECT *
FROM certificate_anchor_report
ORDER BY certificate_id;

-- ============================================================
-- 35. CERTIFICATE EXPIRATION REPORT
-- ============================================================

SELECT
    serial_number,
    subject_common_name,
    expires_at,
    ROUND(
        EXTRACT(
            EPOCH FROM (expires_at - NOW())
        ) / 86400,
        2
    ) AS days_remaining
FROM certificates
WHERE expires_at > NOW()
ORDER BY expires_at;

-- ============================================================
-- 36. REVOCATION REPORT
-- ============================================================

SELECT
    c.serial_number,
    c.subject_common_name,
    r.reason,
    r.revocation_details,
    r.revoked_at
FROM certificate_revocations r
JOIN certificates c
    ON c.certificate_id = r.certificate_id
ORDER BY r.revoked_at DESC;

-- ============================================================
-- 37. CA ISSUANCE AGGREGATION
-- ============================================================

SELECT
    ca.ca_name,
    ca.authority_type,
    COUNT(c.certificate_id) AS issued_certificates,

    COUNT(*) FILTER (
        WHERE c.expires_at <= NOW()
    ) AS expired_certificates,

    COUNT(*) FILTER (
        WHERE c.certificate_status = 'REVOKED'
    ) AS revoked_certificates

FROM certificate_authorities ca

LEFT JOIN certificates c
    ON c.ca_id = ca.ca_id

GROUP BY
    ca.ca_id,
    ca.ca_name,
    ca.authority_type

ORDER BY ca.ca_name;

-- ============================================================
-- 38. VALIDATION RESULT AGGREGATION
-- ============================================================

SELECT
    result,
    COUNT(*) AS validation_count,
    COUNT(DISTINCT certificate_id) AS distinct_certificates
FROM certificate_validations
GROUP BY result
ORDER BY result;

-- ============================================================
-- 39. CTE: COMPLETE TRUST EVALUATION
-- ============================================================

WITH certificate_state AS (

    SELECT
        c.certificate_id,
        c.serial_number,
        c.subject_common_name,
        c.certificate_fingerprint,

        CASE
            WHEN r.revocation_id IS NOT NULL
                THEN 'REVOKED'

            WHEN c.expires_at <= NOW()
                THEN 'EXPIRED'

            WHEN c.certificate_status <> 'VALID'
                THEN 'INVALID_STATUS'

            ELSE 'VALID'
        END AS lifecycle_state

    FROM certificates c

    LEFT JOIN certificate_revocations r
        ON r.certificate_id = c.certificate_id
),

anchor_state AS (

    SELECT
        certificate_id,
        BOOL_OR(anchor_status = 'ANCHORED') AS anchored

    FROM certificate_anchors

    GROUP BY certificate_id
)

SELECT
    s.serial_number,
    s.subject_common_name,
    s.lifecycle_state,

    COALESCE(a.anchored, FALSE) AS blockchain_anchored,

    CASE
        WHEN s.lifecycle_state <> 'VALID'
            THEN 'UNTRUSTED'

        WHEN NOT COALESCE(a.anchored, FALSE)
            THEN 'UNANCHORED'

        ELSE 'ELIGIBLE_FOR_EXTERNAL_CRYPTOGRAPHIC_VALIDATION'
    END AS governance_decision

FROM certificate_state s

LEFT JOIN anchor_state a
    ON a.certificate_id = s.certificate_id

ORDER BY s.serial_number;

-- ============================================================
-- 40. LEDGER INTEGRITY VERIFICATION
-- ============================================================

WITH ordered_audit AS (

    SELECT
        audit_id,
        network_id,
        event_type,
        event_reference,
        event_payload,
        previous_audit_hash,
        audit_hash,

        LAG(audit_hash) OVER (
            PARTITION BY network_id
            ORDER BY audit_id
        ) AS actual_previous_hash

    FROM ledger_audit
)

SELECT
    audit_id,
    event_type,

    CASE
        WHEN previous_audit_hash =
             COALESCE(
                 actual_previous_hash,
                 REPEAT('0', 64)
             )
        AND audit_hash = calculate_audit_hash(
            network_id,
            event_type,
            event_reference,
            event_payload,
            previous_audit_hash
        )
        THEN 'VALID'
        ELSE 'INVALID'
    END AS integrity_status

FROM ordered_audit
ORDER BY audit_id;

-- ============================================================
-- 41. PENDING CERTIFICATE EXPIRATION MONITOR
-- ============================================================

SELECT
    serial_number,
    subject_common_name,
    expires_at,
    CASE
        WHEN expires_at <= NOW()
            THEN 'EXPIRED'
        WHEN expires_at <= NOW() + INTERVAL '30 days'
            THEN 'EXPIRING_WITHIN_30_DAYS'
        ELSE 'NORMAL'
    END AS monitoring_state
FROM certificates
ORDER BY expires_at;

-- ============================================================
-- 42. TRANSACTIONAL ISSUANCE PROCESSING
-- ============================================================

DO $$
DECLARE
    v_request_id BIGINT;
    v_eligible BOOLEAN;
    v_explanation TEXT;
BEGIN

    SELECT request_id
    INTO v_request_id
    FROM issuance_requests
    WHERE processed = FALSE
    ORDER BY requested_at
    LIMIT 1
    FOR UPDATE;

    IF v_request_id IS NULL THEN
        RAISE NOTICE 'No pending issuance requests.';
        RETURN;
    END IF;

    SELECT eligible, explanation
    INTO v_eligible, v_explanation
    FROM validate_issuance_request(v_request_id);

    IF NOT v_eligible THEN
        RAISE NOTICE 'Request rejected: %', v_explanation;
        RETURN;
    END IF;

    UPDATE issuance_requests
    SET processed = TRUE
    WHERE request_id = v_request_id;

    RAISE NOTICE
        'Request % processed: %',
        v_request_id,
        v_explanation;

END;
$$;

-- ============================================================
-- 43. FINAL DATABASE COUNTS
-- ============================================================

SELECT
    (SELECT COUNT(*) FROM certificate_authorities)
        AS authority_count,

    (SELECT COUNT(*) FROM certificates)
        AS certificate_count,

    (SELECT COUNT(*) FROM certificate_revocations)
        AS revocation_count,

    (SELECT COUNT(*) FROM certificate_anchors)
        AS anchor_count,

    (SELECT COUNT(*) FROM ledger_audit)
        AS audit_count;

COMMIT;
