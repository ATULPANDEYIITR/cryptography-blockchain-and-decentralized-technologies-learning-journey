/*
 * SECURE MULTI-PARTY COMPUTATION
 * PostgreSQL 15+
 *
 * Relational model for:
 * - MPC sessions and participants
 * - Secret input ownership
 * - Shamir secret shares
 * - Beaver preprocessing triples
 * - Masked openings
 * - Computation operations
 * - Output authorization
 * - Governance approvals
 * - Protocol audit events
 *
 * Educational database model.
 * It does not implement cryptographic MPC inside PostgreSQL.
 */

BEGIN;

CREATE SCHEMA IF NOT EXISTS secure_mpc;

SET search_path TO secure_mpc, public;

-- ============================================================
-- ENUMERATED DOMAIN TYPES
-- ============================================================

CREATE TYPE session_status AS ENUM (
    'created',
    'sharing',
    'computing',
    'completed',
    'failed',
    'cancelled'
);

CREATE TYPE party_status AS ENUM (
    'invited',
    'authenticated',
    'active',
    'suspended',
    'disconnected'
);

CREATE TYPE operation_type AS ENUM (
    'secret_sharing',
    'addition',
    'multiplication',
    'comparison',
    'aggregation',
    'output_reconstruction'
);

CREATE TYPE operation_status AS ENUM (
    'pending',
    'running',
    'succeeded',
    'failed'
);

CREATE TYPE review_decision AS ENUM (
    'pending',
    'approved',
    'rejected',
    'revoked'
);

CREATE TYPE triple_status AS ENUM (
    'available',
    'reserved',
    'consumed',
    'destroyed'
);

CREATE TYPE check_status AS ENUM (
    'pending',
    'passed',
    'failed'
);

-- ============================================================
-- ORGANIZATIONS AND IDENTITIES
-- ============================================================

CREATE TABLE organizations (
    organization_id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    organization_name VARCHAR(150) NOT NULL UNIQUE,
    created_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE users (
    user_id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    organization_id BIGINT NOT NULL
        REFERENCES organizations(organization_id),
    username VARCHAR(100) NOT NULL,
    email VARCHAR(254) NOT NULL,
    active BOOLEAN NOT NULL DEFAULT TRUE,
    created_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,
    UNIQUE (organization_id, username),
    UNIQUE (email)
);

CREATE TABLE security_roles (
    role_id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    role_name VARCHAR(80) NOT NULL UNIQUE,
    description TEXT NOT NULL
);

CREATE TABLE user_roles (
    user_id BIGINT NOT NULL REFERENCES users(user_id),
    role_id BIGINT NOT NULL REFERENCES security_roles(role_id),
    assigned_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,
    PRIMARY KEY (user_id, role_id)
);

INSERT INTO security_roles(role_name, description)
VALUES
    ('data_owner', 'Controls submission of private inputs'),
    ('mpc_operator', 'Coordinates protocol execution'),
    ('security_officer', 'Reviews protocol security'),
    ('governance_officer', 'Authorizes output disclosure'),
    ('auditor', 'Reads authorized audit records');

-- ============================================================
-- MPC SESSIONS
-- ============================================================

CREATE TABLE mpc_sessions (
    session_id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    session_code VARCHAR(100) NOT NULL UNIQUE,
    session_name VARCHAR(200) NOT NULL,
    coordinator_id BIGINT NOT NULL REFERENCES users(user_id),
    status session_status NOT NULL DEFAULT 'created',

    field_prime NUMERIC(40, 0) NOT NULL,
    threshold_count INTEGER NOT NULL,
    expected_party_count INTEGER NOT NULL,

    purpose TEXT NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,
    started_at TIMESTAMPTZ,
    completed_at TIMESTAMPTZ,

    CONSTRAINT valid_prime CHECK (field_prime > 2),
    CONSTRAINT valid_threshold CHECK (
        threshold_count >= 2
        AND threshold_count <= expected_party_count
    ),
    CONSTRAINT valid_party_count CHECK (
        expected_party_count BETWEEN 2 AND 1000
    ),
    CONSTRAINT valid_completion_time CHECK (
        completed_at IS NULL OR
        (started_at IS NOT NULL AND completed_at >= started_at)
    )
);

CREATE INDEX idx_sessions_status_created
ON mpc_sessions(status, created_at DESC);

-- ============================================================
-- PARTICIPATING PARTIES
-- ============================================================

CREATE TABLE mpc_parties (
    party_id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    session_id BIGINT NOT NULL
        REFERENCES mpc_sessions(session_id) ON DELETE CASCADE,
    organization_id BIGINT NOT NULL
        REFERENCES organizations(organization_id),
    participant_user_id BIGINT NOT NULL
        REFERENCES users(user_id),
    party_number INTEGER NOT NULL,
    status party_status NOT NULL DEFAULT 'invited',
    authenticated_at TIMESTAMPTZ,
    last_heartbeat TIMESTAMPTZ,

    UNIQUE (session_id, party_number),
    UNIQUE (session_id, organization_id),
    UNIQUE (session_id, participant_user_id),

    CHECK (party_number > 0)
);

CREATE INDEX idx_parties_session_status
ON mpc_parties(session_id, status);

-- ============================================================
-- SECRET INPUT REGISTRY
-- ============================================================

CREATE TABLE secret_inputs (
    input_id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    session_id BIGINT NOT NULL
        REFERENCES mpc_sessions(session_id) ON DELETE CASCADE,
    owner_party_id BIGINT NOT NULL
        REFERENCES mpc_parties(party_id),
    input_name VARCHAR(100) NOT NULL,
    field_element_reference VARCHAR(150) NOT NULL,
    submitted_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,
    committed BOOLEAN NOT NULL DEFAULT FALSE,

    UNIQUE (session_id, input_name),
    UNIQUE (input_id, session_id)
);

-- Raw private input values are deliberately not stored here.

-- ============================================================
-- SHAMIR SECRET SHARES
-- ============================================================

CREATE TABLE secret_shares (
    share_id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    input_id BIGINT NOT NULL,
    session_id BIGINT NOT NULL,
    holder_party_id BIGINT NOT NULL REFERENCES mpc_parties(party_id),

    evaluation_x NUMERIC(40, 0) NOT NULL,
    encrypted_share BYTEA NOT NULL,
    encryption_key_reference VARCHAR(200) NOT NULL,

    share_version INTEGER NOT NULL DEFAULT 1,
    created_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,

    FOREIGN KEY (input_id, session_id)
        REFERENCES secret_inputs(input_id, session_id)
        ON DELETE CASCADE,

    UNIQUE (input_id, holder_party_id),
    UNIQUE (input_id, evaluation_x),

    CHECK (evaluation_x > 0),
    CHECK (octet_length(encrypted_share) > 0),
    CHECK (share_version > 0)
);

CREATE INDEX idx_shares_session_holder
ON secret_shares(session_id, holder_party_id);

-- ============================================================
-- BEAVER PREPROCESSING TRIPLES
-- ============================================================

CREATE TABLE preprocessing_triples (
    triple_id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    session_id BIGINT NOT NULL
        REFERENCES mpc_sessions(session_id) ON DELETE CASCADE,

    triple_reference UUID NOT NULL UNIQUE,
    field_prime NUMERIC(40, 0) NOT NULL,

    status triple_status NOT NULL DEFAULT 'available',
    generated_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,
    reserved_at TIMESTAMPTZ,
    consumed_at TIMESTAMPTZ,

    CHECK (field_prime > 2),

    CHECK (
        (status = 'available' AND reserved_at IS NULL
            AND consumed_at IS NULL)
        OR
        (status = 'reserved' AND reserved_at IS NOT NULL
            AND consumed_at IS NULL)
        OR
        (status = 'consumed' AND consumed_at IS NOT NULL)
        OR
        status = 'destroyed'
    )
);

CREATE INDEX idx_available_triples
ON preprocessing_triples(session_id, generated_at)
WHERE status = 'available';

CREATE TABLE preprocessing_triple_shares (
    triple_share_id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    triple_id BIGINT NOT NULL
        REFERENCES preprocessing_triples(triple_id) ON DELETE CASCADE,
    party_id BIGINT NOT NULL REFERENCES mpc_parties(party_id),

    share_component CHAR(1) NOT NULL,
    encrypted_share BYTEA NOT NULL,
    key_reference VARCHAR(200) NOT NULL,

    UNIQUE (triple_id, party_id, share_component),

    CHECK (share_component IN ('A', 'B', 'C')),
    CHECK (octet_length(encrypted_share) > 0)
);

-- ============================================================
-- COMPUTATION OPERATIONS
-- ============================================================

CREATE TABLE mpc_operations (
    operation_id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    session_id BIGINT NOT NULL
        REFERENCES mpc_sessions(session_id) ON DELETE CASCADE,

    operation_sequence INTEGER NOT NULL,
    operation operation_type NOT NULL,
    status operation_status NOT NULL DEFAULT 'pending',

    input_a_id BIGINT REFERENCES secret_inputs(input_id),
    input_b_id BIGINT REFERENCES secret_inputs(input_id),

    output_name VARCHAR(100),
    triple_id BIGINT REFERENCES preprocessing_triples(triple_id),

    started_at TIMESTAMPTZ,
    completed_at TIMESTAMPTZ,
    error_code VARCHAR(80),

    UNIQUE (session_id, operation_sequence),

    CHECK (operation_sequence > 0),
    CHECK (
        completed_at IS NULL OR
        (started_at IS NOT NULL AND completed_at >= started_at)
    ),
    CHECK (
        operation <> 'multiplication' OR triple_id IS NOT NULL
    )
);

CREATE INDEX idx_operations_session_status
ON mpc_operations(session_id, status);

-- ============================================================
-- MASKED OPENINGS
-- ============================================================

CREATE TABLE masked_openings (
    opening_id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    operation_id BIGINT NOT NULL
        REFERENCES mpc_operations(operation_id) ON DELETE CASCADE,

    opening_type CHAR(1) NOT NULL,
    encrypted_contribution BYTEA NOT NULL,
    opening_commitment BYTEA NOT NULL,

    opened_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,

    UNIQUE (operation_id, opening_type),

    CHECK (opening_type IN ('D', 'E')),
    CHECK (octet_length(encrypted_contribution) > 0),
    CHECK (octet_length(opening_commitment) > 0)
);

-- ============================================================
-- AUTOMATED STATUS CHECKS
-- ============================================================

CREATE TABLE protocol_checks (
    check_id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    session_id BIGINT NOT NULL
        REFERENCES mpc_sessions(session_id) ON DELETE CASCADE,

    check_name VARCHAR(120) NOT NULL,
    status check_status NOT NULL DEFAULT 'pending',
    checked_at TIMESTAMPTZ,
    details JSONB NOT NULL DEFAULT '{}'::JSONB,

    UNIQUE (session_id, check_name)
);

CREATE INDEX idx_protocol_checks_status
ON protocol_checks(session_id, status);

-- ============================================================
-- GOVERNANCE AND APPROVALS
-- ============================================================

CREATE TABLE approval_policies (
    policy_id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    policy_name VARCHAR(150) NOT NULL UNIQUE,

    required_approvals INTEGER NOT NULL,
    require_security_approval BOOLEAN NOT NULL DEFAULT TRUE,
    require_governance_approval BOOLEAN NOT NULL DEFAULT TRUE,
    require_all_parties BOOLEAN NOT NULL DEFAULT FALSE,

    allow_output_reconstruction BOOLEAN NOT NULL DEFAULT FALSE,

    created_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,

    CHECK (required_approvals >= 1)
);

CREATE TABLE session_approvals (
    approval_id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    session_id BIGINT NOT NULL
        REFERENCES mpc_sessions(session_id) ON DELETE CASCADE,

    reviewer_id BIGINT NOT NULL REFERENCES users(user_id),
    policy_id BIGINT NOT NULL REFERENCES approval_policies(policy_id),

    reviewer_role VARCHAR(80) NOT NULL,
    decision review_decision NOT NULL DEFAULT 'pending',
    comments TEXT,

    reviewed_at TIMESTAMPTZ,

    UNIQUE (session_id, reviewer_id, policy_id),

    CHECK (
        (decision = 'pending' AND reviewed_at IS NULL)
        OR
        (decision <> 'pending' AND reviewed_at IS NOT NULL)
    )
);

CREATE INDEX idx_approvals_session_decision
ON session_approvals(session_id, decision);

-- ============================================================
-- OUTPUT DISCLOSURE
-- ============================================================

CREATE TABLE authorized_outputs (
    output_id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    session_id BIGINT NOT NULL
        REFERENCES mpc_sessions(session_id) ON DELETE CASCADE,

    output_name VARCHAR(100) NOT NULL,
    output_commitment BYTEA NOT NULL,

    disclosure_authorized BOOLEAN NOT NULL DEFAULT FALSE,
    reconstructed_at TIMESTAMPTZ,

    UNIQUE (session_id, output_name),

    CHECK (octet_length(output_commitment) > 0),
    CHECK (
        reconstructed_at IS NULL OR disclosure_authorized = TRUE
    )
);

-- ============================================================
-- AUDIT TRAIL
-- ============================================================

CREATE TABLE audit_events (
    audit_id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    session_id BIGINT REFERENCES mpc_sessions(session_id),
    actor_user_id BIGINT REFERENCES users(user_id),

    event_type VARCHAR(120) NOT NULL,
    event_details JSONB NOT NULL DEFAULT '{}'::JSONB,

    previous_event_hash BYTEA,
    event_hash BYTEA NOT NULL,

    created_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,

    CHECK (octet_length(event_hash) = 32),
    CHECK (
        previous_event_hash IS NULL OR
        octet_length(previous_event_hash) = 32
    )
);

CREATE INDEX idx_audit_session_time
ON audit_events(session_id, created_at DESC);

-- ============================================================
-- TRIGGER: PREVENT MODIFICATION OF CONSUMED TRIPLES
-- ============================================================

CREATE OR REPLACE FUNCTION prevent_consumed_triple_modification()
RETURNS TRIGGER
LANGUAGE plpgsql
AS $$
BEGIN
    IF OLD.status IN ('consumed', 'destroyed') THEN
        RAISE EXCEPTION
            'Consumed or destroyed preprocessing material is immutable';
    END IF;

    RETURN NEW;
END;
$$;

CREATE TRIGGER trg_triple_immutability
BEFORE UPDATE ON preprocessing_triples
FOR EACH ROW
EXECUTE FUNCTION prevent_consumed_triple_modification();

-- ============================================================
-- TRIGGER: VALIDATE PARTY OWNERSHIP
-- ============================================================

CREATE OR REPLACE FUNCTION validate_input_party_session()
RETURNS TRIGGER
LANGUAGE plpgsql
AS $$
DECLARE
    actual_session BIGINT;
BEGIN
    SELECT session_id
    INTO actual_session
    FROM mpc_parties
    WHERE party_id = NEW.owner_party_id;

    IF actual_session IS NULL OR actual_session <> NEW.session_id THEN
        RAISE EXCEPTION
            'Input owner must belong to the same MPC session';
    END IF;

    RETURN NEW;
END;
$$;

CREATE TRIGGER trg_input_party_validation
BEFORE INSERT OR UPDATE ON secret_inputs
FOR EACH ROW
EXECUTE FUNCTION validate_input_party_session();

-- ============================================================
-- TRIGGER: VALIDATE OPERATION TRIPLE OWNERSHIP
-- ============================================================

CREATE OR REPLACE FUNCTION validate_operation_triple_session()
RETURNS TRIGGER
LANGUAGE plpgsql
AS $$
DECLARE
    triple_session BIGINT;
BEGIN
    IF NEW.triple_id IS NOT NULL THEN
        SELECT session_id
        INTO triple_session
        FROM preprocessing_triples
        WHERE triple_id = NEW.triple_id;

        IF triple_session IS NULL OR triple_session <> NEW.session_id THEN
            RAISE EXCEPTION
                'Preprocessing triple belongs to another session';
        END IF;
    END IF;

    RETURN NEW;
END;
$$;

CREATE TRIGGER trg_operation_triple_validation
BEFORE INSERT OR UPDATE ON mpc_operations
FOR EACH ROW
EXECUTE FUNCTION validate_operation_triple_session();

-- ============================================================
-- FUNCTION: EVALUATE MERGE-LIKE MPC SESSION ELIGIBILITY
-- ============================================================

CREATE OR REPLACE FUNCTION evaluate_session_eligibility(
    p_session_id BIGINT,
    p_policy_id BIGINT
)
RETURNS TABLE (
    eligible BOOLEAN,
    participant_count BIGINT,
    active_participant_count BIGINT,
    approval_count BIGINT,
    passed_check_count BIGINT,
    failed_check_count BIGINT,
    explanation TEXT
)
LANGUAGE plpgsql
AS $$
DECLARE
    v_required_approvals INTEGER;
    v_require_security BOOLEAN;
    v_require_governance BOOLEAN;
    v_require_all_parties BOOLEAN;
    v_session_status session_status;
    v_expected_parties INTEGER;
    v_threshold INTEGER;
BEGIN
    SELECT
        s.status,
        s.expected_party_count,
        s.threshold_count,
        p.required_approvals,
        p.require_security_approval,
        p.require_governance_approval,
        p.require_all_parties
    INTO
        v_session_status,
        v_expected_parties,
        v_threshold,
        v_required_approvals,
        v_require_security,
        v_require_governance,
        v_require_all_parties
    FROM mpc_sessions s
    CROSS JOIN approval_policies p
    WHERE s.session_id = p_session_id
      AND p.policy_id = p_policy_id;

    IF NOT FOUND THEN
        RAISE EXCEPTION 'Session or policy not found';
    END IF;

    RETURN QUERY
    WITH party_stats AS (
        SELECT
            COUNT(*) AS total,
            COUNT(*) FILTER (
                WHERE status = 'active'
            ) AS active
        FROM mpc_parties
        WHERE session_id = p_session_id
    ),
    approval_stats AS (
        SELECT
            COUNT(*) FILTER (
                WHERE decision = 'approved'
            ) AS approved,

            BOOL_OR(
                decision = 'approved'
                AND reviewer_role = 'security_officer'
            ) AS security_approved,

            BOOL_OR(
                decision = 'approved'
                AND reviewer_role = 'governance_officer'
            ) AS governance_approved
        FROM session_approvals
        WHERE session_id = p_session_id
          AND policy_id = p_policy_id
    ),
    check_stats AS (
        SELECT
            COUNT(*) FILTER (
                WHERE status = 'passed'
            ) AS passed,

            COUNT(*) FILTER (
                WHERE status = 'failed'
            ) AS failed,

            COUNT(*) FILTER (
                WHERE status = 'pending'
            ) AS pending
        FROM protocol_checks
        WHERE session_id = p_session_id
    )
    SELECT
        (
            ps.active >= v_threshold
            AND (
                NOT v_require_all_parties
                OR ps.active = v_expected_parties
            )
            AND aps.approved >= v_required_approvals
            AND (
                NOT v_require_security
                OR COALESCE(aps.security_approved, FALSE)
            )
            AND (
                NOT v_require_governance
                OR COALESCE(aps.governance_approved, FALSE)
            )
            AND cs.failed = 0
            AND cs.pending = 0
            AND v_session_status IN ('sharing', 'completed')
        ),

        ps.total,
        ps.active,
        aps.approved,
        cs.passed,
        cs.failed,

        CASE
            WHEN ps.active < v_threshold
                THEN 'Insufficient active participants'
            WHEN v_require_all_parties
                 AND ps.active <> v_expected_parties
                THEN 'All expected participants must be active'
            WHEN aps.approved < v_required_approvals
                THEN 'Required approvals are missing'
            WHEN v_require_security
                 AND NOT COALESCE(aps.security_approved, FALSE)
                THEN 'Security approval missing'
            WHEN v_require_governance
                 AND NOT COALESCE(aps.governance_approved, FALSE)
                THEN 'Governance approval missing'
            WHEN cs.failed > 0
                THEN 'One or more protocol checks failed'
            WHEN cs.pending > 0
                THEN 'Protocol checks remain pending'
            WHEN v_session_status NOT IN ('sharing', 'completed')
                THEN 'Session state does not permit authorization'
            ELSE 'Session satisfies governance requirements'
        END

    FROM party_stats ps
    CROSS JOIN approval_stats aps
    CROSS JOIN check_stats cs;
END;
$$;

-- ============================================================
-- PROCEDURE: RESERVE A BEAVER TRIPLE
-- ============================================================

CREATE OR REPLACE PROCEDURE reserve_beaver_triple(
    p_triple_id BIGINT
)
LANGUAGE plpgsql
AS $$
BEGIN
    UPDATE preprocessing_triples
    SET
        status = 'reserved',
        reserved_at = CURRENT_TIMESTAMP
    WHERE triple_id = p_triple_id
      AND status = 'available';

    IF NOT FOUND THEN
        RAISE EXCEPTION
            'Triple does not exist or is unavailable';
    END IF;
END;
$$;

-- ============================================================
-- PROCEDURE: CONSUME A RESERVED TRIPLE
-- ============================================================

CREATE OR REPLACE PROCEDURE consume_beaver_triple(
    p_triple_id BIGINT
)
LANGUAGE plpgsql
AS $$
BEGIN
    UPDATE preprocessing_triples
    SET
        status = 'consumed',
        consumed_at = CURRENT_TIMESTAMP
    WHERE triple_id = p_triple_id
      AND status = 'reserved';

    IF NOT FOUND THEN
        RAISE EXCEPTION
            'Only reserved triples can be consumed';
    END IF;
END;
$$;

-- ============================================================
-- PROCEDURE: AUTHORIZE OUTPUT DISCLOSURE
-- ============================================================

CREATE OR REPLACE PROCEDURE authorize_output(
    p_output_id BIGINT,
    p_policy_id BIGINT
)
LANGUAGE plpgsql
AS $$
DECLARE
    v_session_id BIGINT;
    v_authorized BOOLEAN;
BEGIN
    SELECT session_id
    INTO v_session_id
    FROM authorized_outputs
    WHERE output_id = p_output_id
    FOR UPDATE;

    IF NOT FOUND THEN
        RAISE EXCEPTION 'Output not found';
    END IF;

    SELECT eligible
    INTO v_authorized
    FROM evaluate_session_eligibility(
        v_session_id,
        p_policy_id
    );

    IF NOT COALESCE(v_authorized, FALSE) THEN
        RAISE EXCEPTION
            'Output disclosure authorization denied';
    END IF;

    UPDATE authorized_outputs
    SET disclosure_authorized = TRUE
    WHERE output_id = p_output_id;
END;
$$;

-- ============================================================
-- SAMPLE DATA
-- ============================================================

INSERT INTO organizations(organization_name)
VALUES
    ('North Finance'),
    ('South Finance'),
    ('Independent Security Authority');

INSERT INTO users(organization_id, username, email)
VALUES
    (1, 'north_owner', 'north@example.org'),
    (2, 'south_owner', 'south@example.org'),
    (3, 'security_officer', 'security@example.org'),
    (3, 'governance_officer', 'governance@example.org'),
    (3, 'mpc_operator', 'operator@example.org');

INSERT INTO mpc_sessions(
    session_code,
    session_name,
    coordinator_id,
    status,
    field_prime,
    threshold_count,
    expected_party_count,
    purpose,
    started_at
)
VALUES (
    'FINANCE-MPC-001',
    'Confidential Financial Aggregation',
    5,
    'sharing',
    2147483647,
    2,
    2,
    'Calculate combined financial exposure without disclosing individual inputs',
    CURRENT_TIMESTAMP
);

INSERT INTO mpc_parties(
    session_id,
    organization_id,
    participant_user_id,
    party_number,
    status,
    authenticated_at,
    last_heartbeat
)
VALUES
    (1, 1, 1, 1, 'active', CURRENT_TIMESTAMP, CURRENT_TIMESTAMP),
    (1, 2, 2, 2, 'active', CURRENT_TIMESTAMP, CURRENT_TIMESTAMP);

INSERT INTO secret_inputs(
    session_id,
    owner_party_id,
    input_name,
    field_element_reference,
    committed
)
VALUES
    (1, 1, 'north_exposure', 'VAULT-REF-NORTH-001', TRUE),
    (1, 2, 'south_exposure', 'VAULT-REF-SOUTH-001', TRUE);

INSERT INTO approval_policies(
    policy_name,
    required_approvals,
    require_security_approval,
    require_governance_approval,
    require_all_parties,
    allow_output_reconstruction
)
VALUES (
    'FINANCIAL-AGGREGATION-POLICY',
    2,
    TRUE,
    TRUE,
    TRUE,
    TRUE
);

INSERT INTO session_approvals(
    session_id,
    reviewer_id,
    policy_id,
    reviewer_role,
    decision,
    comments,
    reviewed_at
)
VALUES
    (
        1, 3, 1, 'security_officer',
        'approved',
        'Protocol security review passed',
        CURRENT_TIMESTAMP
    ),
    (
        1, 4, 1, 'governance_officer',
        'approved',
        'Data disclosure policy reviewed',
        CURRENT_TIMESTAMP
    );

INSERT INTO protocol_checks(
    session_id,
    check_name,
    status,
    checked_at,
    details
)
VALUES
    (
        1,
        'participant_authentication',
        'passed',
        CURRENT_TIMESTAMP,
        '{"authenticated_parties": 2}'::JSONB
    ),
    (
        1,
        'threshold_validation',
        'passed',
        CURRENT_TIMESTAMP,
        '{"threshold": 2}'::JSONB
    ),
    (
        1,
        'input_commitment_validation',
        'passed',
        CURRENT_TIMESTAMP,
        '{"committed_inputs": 2}'::JSONB
    ),
    (
        1,
        'network_security_validation',
        'passed',
        CURRENT_TIMESTAMP,
        '{"transport_encryption": true}'::JSONB
    );

INSERT INTO preprocessing_triples(
    session_id,
    triple_reference,
    field_prime
)
VALUES (
    1,
    '11111111-1111-4111-8111-111111111111',
    2147483647
);

INSERT INTO mpc_operations(
    session_id,
    operation_sequence,
    operation,
    status,
    input_a_id,
    input_b_id,
    triple_id
)
VALUES (
    1,
    1,
    'multiplication',
    'pending',
    1,
    2,
    1
);

INSERT INTO authorized_outputs(
    session_id,
    output_name,
    output_commitment
)
VALUES (
    1,
    'combined_exposure',
    decode(
        '0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef',
        'hex'
    )
);

INSERT INTO audit_events(
    session_id,
    actor_user_id,
    event_type,
    event_details,
    event_hash
)
VALUES (
    1,
    5,
    'SESSION_CREATED',
    '{"session_code":"FINANCE-MPC-001"}'::JSONB,
    decode(
        '0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef',
        'hex'
    )
);

-- ============================================================
-- QUERY 1: SESSION AND PARTICIPANT RETRIEVAL
-- ============================================================

SELECT
    s.session_code,
    s.session_name,
    s.status,
    p.party_number,
    o.organization_name,
    p.status AS party_status
FROM mpc_sessions s
JOIN mpc_parties p
    ON p.session_id = s.session_id
JOIN organizations o
    ON o.organization_id = p.organization_id
WHERE s.session_code = 'FINANCE-MPC-001'
ORDER BY p.party_number;

-- ============================================================
-- QUERY 2: SECRET-SHARE VALIDATION
-- ============================================================

SELECT
    si.input_name,
    COUNT(ss.share_id) AS distributed_shares,
    COUNT(DISTINCT ss.holder_party_id) AS distinct_holders,
    COUNT(DISTINCT ss.evaluation_x) AS distinct_coordinates
FROM secret_inputs si
LEFT JOIN secret_shares ss
    ON ss.input_id = si.input_id
WHERE si.session_id = 1
GROUP BY si.input_id, si.input_name;

-- ============================================================
-- QUERY 3: PARTICIPANT AGGREGATION
-- ============================================================

SELECT
    session_id,
    COUNT(*) AS total_participants,
    COUNT(*) FILTER (
        WHERE status = 'active'
    ) AS active_participants,
    COUNT(*) FILTER (
        WHERE status = 'disconnected'
    ) AS disconnected_participants
FROM mpc_parties
GROUP BY session_id;

-- ============================================================
-- QUERY 4: GOVERNANCE ELIGIBILITY
-- ============================================================

SELECT *
FROM evaluate_session_eligibility(1, 1);

-- ============================================================
-- QUERY 5: STATUS CHECK REPORT
-- ============================================================

SELECT
    check_name,
    status,
    checked_at,
    details
FROM protocol_checks
WHERE session_id = 1
ORDER BY check_name;

-- ============================================================
-- QUERY 6: PREPROCESSING MATERIAL REPORT
-- ============================================================

SELECT
    session_id,
    status,
    COUNT(*) AS triple_count
FROM preprocessing_triples
GROUP BY session_id, status
ORDER BY session_id, status;

-- ============================================================
-- QUERY 7: AUDIT REPORT
-- ============================================================

SELECT
    event_type,
    event_details,
    created_at
FROM audit_events
WHERE session_id = 1
ORDER BY audit_id;

-- ============================================================
-- QUERY 8: CTE-BASED SESSION GOVERNANCE REPORT
-- ============================================================

WITH participant_summary AS (
    SELECT
        session_id,
        COUNT(*) FILTER (
            WHERE status = 'active'
        ) AS active_count
    FROM mpc_parties
    GROUP BY session_id
),
approval_summary AS (
    SELECT
        session_id,
        COUNT(*) FILTER (
            WHERE decision = 'approved'
        ) AS approval_count
    FROM session_approvals
    WHERE policy_id = 1
    GROUP BY session_id
),
check_summary AS (
    SELECT
        session_id,
        COUNT(*) FILTER (
            WHERE status = 'failed'
        ) AS failed_checks
    FROM protocol_checks
    GROUP BY session_id
)
SELECT
    s.session_code,
    s.status,
    COALESCE(p.active_count, 0) AS active_parties,
    COALESCE(a.approval_count, 0) AS approvals,
    COALESCE(c.failed_checks, 0) AS failed_checks
FROM mpc_sessions s
LEFT JOIN participant_summary p USING (session_id)
LEFT JOIN approval_summary a USING (session_id)
LEFT JOIN check_summary c USING (session_id);

-- ============================================================
-- QUERY 9: IDENTIFY UNRESOLVED OPERATIONS
-- ============================================================

SELECT
    operation_id,
    operation_sequence,
    operation,
    status
FROM mpc_operations
WHERE session_id = 1
  AND status IN ('pending', 'running', 'failed')
ORDER BY operation_sequence;

-- ============================================================
-- TRANSACTION: RESERVE AND CONSUME A TRIPLE
-- ============================================================

DO $$
BEGIN
    -- The procedure fails safely if the triple is unavailable.
    CALL reserve_beaver_triple(1);
    CALL consume_beaver_triple(1);
END;
$$;

-- ============================================================
-- TRANSACTION: OUTPUT DISCLOSURE AUTHORIZATION
-- ============================================================

DO $$
BEGIN
    CALL authorize_output(1, 1);
END;
$$;

-- ============================================================
-- FINAL OUTPUT AUTHORIZATION REPORT
-- ============================================================

SELECT
    output_name,
    disclosure_authorized,
    reconstructed_at
FROM authorized_outputs
WHERE session_id = 1;

COMMIT;
