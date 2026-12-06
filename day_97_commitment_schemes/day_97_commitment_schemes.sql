/*
 * COMMITMENT SCHEME MANAGEMENT DATABASE
 *
 * PostgreSQL implementation of a cryptographic commit-reveal protocol.
 *
 * Algorithm:
 * SHA-256(
 *   'CS1' ||
 *   uint32_be(length(context)) || context ||
 *   uint32_be(length(message)) || message ||
 *   uint32_be(length(nonce)) || nonce
 * )
 *
 * Requires PostgreSQL pgcrypto extension.
 *
 * Execute using a role permitted to install pgcrypto.
 */

CREATE EXTENSION IF NOT EXISTS pgcrypto;

DROP SCHEMA IF EXISTS commitment_system CASCADE;

CREATE SCHEMA commitment_system;

SET search_path TO commitment_system, public;

-- ============================================================
-- ENUMERATIONS
-- ============================================================

CREATE TYPE commitment_state AS ENUM (
    'COMMITTED',
    'REVEALED',
    'EXPIRED'
);

CREATE TYPE reveal_result AS ENUM (
    'VALID',
    'INVALID',
    'PENDING',
    'EXPIRED'
);

CREATE TYPE participant_role AS ENUM (
    'COMMITTER',
    'VERIFIER',
    'AUDITOR',
    'ADMINISTRATOR'
);

CREATE TYPE audit_action AS ENUM (
    'COMMIT_CREATED',
    'REVEAL_ATTEMPTED',
    'REVEAL_ACCEPTED',
    'REVEAL_REJECTED',
    'COMMIT_EXPIRED'
);

-- ============================================================
-- ORGANIZATIONAL ENTITIES
-- ============================================================

CREATE TABLE participants (
    participant_id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    username VARCHAR(100) NOT NULL UNIQUE,
    email VARCHAR(255) NOT NULL UNIQUE,
    role participant_role NOT NULL,
    active BOOLEAN NOT NULL DEFAULT TRUE,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE commitment_sessions (
    session_id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    session_name VARCHAR(150) NOT NULL,
    context VARCHAR(255) NOT NULL,
    description TEXT,
    opens_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    closes_at TIMESTAMPTZ,
    maximum_commitments INTEGER NOT NULL DEFAULT 10000,
    created_by BIGINT NOT NULL REFERENCES participants(participant_id),
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),

    CHECK (maximum_commitments > 0),
    CHECK (closes_at IS NULL OR closes_at > opens_at),
    UNIQUE (session_name)
);

-- ============================================================
-- CRYPTOGRAPHIC COMMITMENT RECORDS
-- ============================================================

CREATE TABLE commitments (
    commitment_id UUID PRIMARY KEY DEFAULT gen_random_uuid(),

    session_id BIGINT NOT NULL
        REFERENCES commitment_sessions(session_id),

    participant_id BIGINT NOT NULL
        REFERENCES participants(participant_id),

    commitment_hash BYTEA NOT NULL,

    algorithm VARCHAR(30) NOT NULL DEFAULT 'SHA-256',

    protocol_version VARCHAR(10) NOT NULL DEFAULT 'CS1',

    state commitment_state NOT NULL DEFAULT 'COMMITTED',

    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),

    expires_at TIMESTAMPTZ,

    revealed_at TIMESTAMPTZ,

    revealed_message TEXT,

    -- The secret nonce is deliberately not stored here.
    UNIQUE (session_id, participant_id),

    CHECK (octet_length(commitment_hash) = 32),
    CHECK (algorithm = 'SHA-256'),
    CHECK (protocol_version = 'CS1'),
    CHECK (expires_at IS NULL OR expires_at > created_at),

    CHECK (
        (
            state = 'COMMITTED'
            AND revealed_at IS NULL
            AND revealed_message IS NULL
        )
        OR
        (
            state = 'REVEALED'
            AND revealed_at IS NOT NULL
            AND revealed_message IS NOT NULL
        )
        OR
        (
            state = 'EXPIRED'
            AND revealed_at IS NULL
            AND revealed_message IS NULL
        )
    )
);

CREATE INDEX idx_commitments_session
    ON commitments(session_id);

CREATE INDEX idx_commitments_participant
    ON commitments(participant_id);

CREATE INDEX idx_commitments_pending
    ON commitments(expires_at)
    WHERE state = 'COMMITTED';

CREATE INDEX idx_commitments_created
    ON commitments(created_at DESC);

-- ============================================================
-- REVEAL SUBMISSIONS
-- ============================================================

CREATE TABLE reveal_submissions (
    submission_id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,

    commitment_id UUID NOT NULL
        REFERENCES commitments(commitment_id),

    submitted_by BIGINT NOT NULL
        REFERENCES participants(participant_id),

    submitted_message TEXT NOT NULL,

    submitted_nonce BYTEA NOT NULL,

    submitted_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),

    result reveal_result NOT NULL DEFAULT 'PENDING',

    failure_reason TEXT,

    CHECK (octet_length(submitted_nonce) = 32)
);

CREATE INDEX idx_reveal_commitment
    ON reveal_submissions(commitment_id, submitted_at DESC);

-- ============================================================
-- AUDIT LOG
-- ============================================================

CREATE TABLE commitment_audit (
    audit_id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,

    commitment_id UUID
        REFERENCES commitments(commitment_id),

    participant_id BIGINT
        REFERENCES participants(participant_id),

    action audit_action NOT NULL,

    details JSONB NOT NULL DEFAULT '{}'::JSONB,

    occurred_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX idx_audit_commitment
    ON commitment_audit(commitment_id, occurred_at DESC);

-- ============================================================
-- CANONICAL ENCODING
-- ============================================================

CREATE FUNCTION encode_commitment_payload(
    p_context TEXT,
    p_message TEXT,
    p_nonce BYTEA
)
RETURNS BYTEA
LANGUAGE plpgsql
IMMUTABLE
STRICT
AS $$
DECLARE
    context_bytes BYTEA;
    message_bytes BYTEA;
BEGIN
    IF p_context = '' THEN
        RAISE EXCEPTION 'Context cannot be empty.';
    END IF;

    IF octet_length(p_nonce) <> 32 THEN
        RAISE EXCEPTION 'Nonce must contain exactly 32 bytes.';
    END IF;

    context_bytes := convert_to(p_context, 'UTF8');
    message_bytes := convert_to(p_message, 'UTF8');

    IF octet_length(context_bytes) > 1000000
       OR octet_length(message_bytes) > 1000000 THEN
        RAISE EXCEPTION 'Input exceeds maximum permitted size.';
    END IF;

    RETURN
        convert_to('CS1', 'UTF8')
        || int4send(octet_length(context_bytes))
        || context_bytes
        || int4send(octet_length(message_bytes))
        || message_bytes
        || int4send(octet_length(p_nonce))
        || p_nonce;
END;
$$;

-- ============================================================
-- COMMITMENT GENERATION
-- ============================================================

CREATE FUNCTION calculate_commitment(
    p_context TEXT,
    p_message TEXT,
    p_nonce BYTEA
)
RETURNS BYTEA
LANGUAGE SQL
IMMUTABLE
STRICT
AS $$
    SELECT digest(
        encode_commitment_payload(
            p_context,
            p_message,
            p_nonce
        ),
        'sha256'
    );
$$;

-- ============================================================
-- STATE TRANSITION ENFORCEMENT
-- ============================================================

CREATE FUNCTION enforce_commitment_state()
RETURNS TRIGGER
LANGUAGE plpgsql
AS $$
BEGIN
    IF OLD.state = 'REVEALED' OR OLD.state = 'EXPIRED' THEN
        IF NEW.state <> OLD.state THEN
            RAISE EXCEPTION
                'Terminal commitment states cannot be changed.';
        END IF;
    END IF;

    IF OLD.state = 'COMMITTED' AND NEW.state = 'REVEALED' THEN
        IF NEW.revealed_at IS NULL
           OR NEW.revealed_message IS NULL THEN
            RAISE EXCEPTION
                'Reveal data is required for state transition.';
        END IF;
    END IF;

    IF OLD.state = 'COMMITTED' AND NEW.state = 'EXPIRED' THEN
        IF NEW.revealed_at IS NOT NULL
           OR NEW.revealed_message IS NOT NULL THEN
            RAISE EXCEPTION
                'Expired commitments cannot contain reveal data.';
        END IF;
    END IF;

    IF NEW.commitment_hash <> OLD.commitment_hash THEN
        RAISE EXCEPTION
            'Existing commitment hashes are immutable.';
    END IF;

    RETURN NEW;
END;
$$;

CREATE TRIGGER trg_commitment_state
BEFORE UPDATE ON commitments
FOR EACH ROW
EXECUTE FUNCTION enforce_commitment_state();

-- ============================================================
-- COMMITMENT CREATION
-- ============================================================

CREATE FUNCTION create_commitment(
    p_session_id BIGINT,
    p_participant_id BIGINT,
    p_message TEXT,
    p_nonce BYTEA
)
RETURNS UUID
LANGUAGE plpgsql
AS $$
DECLARE
    v_context TEXT;
    v_commitment_id UUID;
    v_hash BYTEA;
    v_expiry TIMESTAMPTZ;
    v_count INTEGER;
    v_maximum INTEGER;
    v_active BOOLEAN;
    v_now TIMESTAMPTZ := clock_timestamp();
BEGIN
    IF p_message IS NULL OR p_nonce IS NULL THEN
        RAISE EXCEPTION 'Message and nonce are required.';
    END IF;

    IF octet_length(p_nonce) <> 32 THEN
        RAISE EXCEPTION 'Nonce must contain 32 bytes.';
    END IF;

    SELECT
        context,
        closes_at,
        maximum_commitments
    INTO
        v_context,
        v_expiry,
        v_maximum
    FROM commitment_sessions
    WHERE session_id = p_session_id
      AND opens_at <= v_now
      AND (closes_at IS NULL OR closes_at > v_now)
    FOR UPDATE;

    IF NOT FOUND THEN
        RAISE EXCEPTION 'Session is unavailable.';
    END IF;

    SELECT active
    INTO v_active
    FROM participants
    WHERE participant_id = p_participant_id
    FOR SHARE;

    IF NOT FOUND OR NOT v_active THEN
        RAISE EXCEPTION 'Participant is unavailable.';
    END IF;

    SELECT COUNT(*)
    INTO v_count
    FROM commitments
    WHERE session_id = p_session_id;

    IF v_count >= v_maximum THEN
        RAISE EXCEPTION 'Session commitment capacity reached.';
    END IF;

    v_hash := calculate_commitment(
        v_context,
        p_message,
        p_nonce
    );

    INSERT INTO commitments (
        session_id,
        participant_id,
        commitment_hash,
        expires_at
    )
    VALUES (
        p_session_id,
        p_participant_id,
        v_hash,
        v_expiry
    )
    RETURNING commitment_id INTO v_commitment_id;

    INSERT INTO commitment_audit (
        commitment_id,
        participant_id,
        action,
        details
    )
    VALUES (
        v_commitment_id,
        p_participant_id,
        'COMMIT_CREATED',
        jsonb_build_object(
            'algorithm', 'SHA-256',
            'protocol', 'CS1'
        )
    );

    RETURN v_commitment_id;
END;
$$;

-- ============================================================
-- REVEAL AND VERIFICATION
-- ============================================================

CREATE FUNCTION verify_reveal(
    p_commitment_id UUID,
    p_message TEXT,
    p_nonce BYTEA,
    p_verifier_id BIGINT
)
RETURNS reveal_result
LANGUAGE plpgsql
AS $$
DECLARE
    v_commitment commitments%ROWTYPE;
    v_context TEXT;
    v_candidate BYTEA;
    v_result reveal_result;
    v_active BOOLEAN;
BEGIN
    IF p_message IS NULL OR p_nonce IS NULL THEN
        RAISE EXCEPTION 'Reveal message and nonce are required.';
    END IF;

    IF octet_length(p_nonce) <> 32 THEN
        RAISE EXCEPTION 'Nonce must contain exactly 32 bytes.';
    END IF;

    SELECT active
    INTO v_active
    FROM participants
    WHERE participant_id = p_verifier_id
      AND role IN ('VERIFIER', 'ADMINISTRATOR')
    FOR SHARE;

    IF NOT FOUND OR NOT v_active THEN
        RAISE EXCEPTION 'Verifier is not authorized.';
    END IF;

    SELECT c.*, s.context
    INTO v_commitment
    FROM commitments c
    JOIN commitment_sessions s
      ON s.session_id = c.session_id
    WHERE c.commitment_id = p_commitment_id
    FOR UPDATE OF c;

    IF NOT FOUND THEN
        RAISE EXCEPTION 'Unknown commitment.';
    END IF;

    IF v_commitment.state = 'EXPIRED' THEN
        v_result := 'EXPIRED';

    ELSIF v_commitment.state = 'REVEALED' THEN
        v_result := 'INVALID';

    ELSIF v_commitment.expires_at IS NOT NULL
       AND v_commitment.expires_at <= clock_timestamp() THEN

        UPDATE commitments
        SET state = 'EXPIRED'
        WHERE commitment_id = p_commitment_id;

        INSERT INTO commitment_audit (
            commitment_id,
            participant_id,
            action
        )
        VALUES (
            p_commitment_id,
            p_verifier_id,
            'COMMIT_EXPIRED'
        );

        v_result := 'EXPIRED';

    ELSE
        SELECT context
        INTO v_context
        FROM commitment_sessions
        WHERE session_id = v_commitment.session_id;

        v_candidate := calculate_commitment(
            v_context,
            p_message,
            p_nonce
        );

        IF v_candidate = v_commitment.commitment_hash THEN
            UPDATE commitments
            SET
                state = 'REVEALED',
                revealed_at = clock_timestamp(),
                revealed_message = p_message
            WHERE commitment_id = p_commitment_id;

            v_result := 'VALID';

            INSERT INTO commitment_audit (
                commitment_id,
                participant_id,
                action
            )
            VALUES (
                p_commitment_id,
                p_verifier_id,
                'REVEAL_ACCEPTED'
            );

        ELSE
            v_result := 'INVALID';

            INSERT INTO commitment_audit (
                commitment_id,
                participant_id,
                action,
                details
            )
            VALUES (
                p_commitment_id,
                p_verifier_id,
                'REVEAL_REJECTED',
                jsonb_build_object(
                    'reason', 'Commitment mismatch'
                )
            );
        END IF;
    END IF;

    INSERT INTO reveal_submissions (
        commitment_id,
        submitted_by,
        submitted_message,
        submitted_nonce,
        result
    )
    VALUES (
        p_commitment_id,
        p_verifier_id,
        p_message,
        p_nonce,
        v_result
    );

    RETURN v_result;
END;
$$;

-- ============================================================
-- EXPIRATION PROCESSING
-- ============================================================

CREATE PROCEDURE expire_commitments()
LANGUAGE plpgsql
AS $$
BEGIN
    WITH expired AS (
        UPDATE commitments
        SET state = 'EXPIRED'
        WHERE state = 'COMMITTED'
          AND expires_at IS NOT NULL
          AND expires_at <= clock_timestamp()
        RETURNING commitment_id, participant_id
    )
    INSERT INTO commitment_audit (
        commitment_id,
        participant_id,
        action
    )
    SELECT
        commitment_id,
        participant_id,
        'COMMIT_EXPIRED'
    FROM expired;
END;
$$;

-- ============================================================
-- REPORTING VIEWS
-- ============================================================

CREATE VIEW commitment_session_report AS
SELECT
    s.session_id,
    s.session_name,
    s.context,
    COUNT(c.commitment_id) AS total_commitments,

    COUNT(*) FILTER (
        WHERE c.state = 'COMMITTED'
    ) AS pending_commitments,

    COUNT(*) FILTER (
        WHERE c.state = 'REVEALED'
    ) AS revealed_commitments,

    COUNT(*) FILTER (
        WHERE c.state = 'EXPIRED'
    ) AS expired_commitments,

    ROUND(
        100.0 * COUNT(*) FILTER (
            WHERE c.state = 'REVEALED'
        ) / NULLIF(COUNT(c.commitment_id), 0),
        2
    ) AS reveal_percentage

FROM commitment_sessions s
LEFT JOIN commitments c
    ON c.session_id = s.session_id
GROUP BY
    s.session_id,
    s.session_name,
    s.context;

CREATE VIEW commitment_verification_report AS
SELECT
    c.commitment_id,
    s.session_name,
    p.username,
    c.state,
    c.created_at,
    c.revealed_at,
    COUNT(r.submission_id) AS reveal_attempts,

    COUNT(r.submission_id) FILTER (
        WHERE r.result = 'VALID'
    ) AS successful_attempts,

    COUNT(r.submission_id) FILTER (
        WHERE r.result = 'INVALID'
    ) AS failed_attempts

FROM commitments c
JOIN commitment_sessions s
    ON s.session_id = c.session_id
JOIN participants p
    ON p.participant_id = c.participant_id
LEFT JOIN reveal_submissions r
    ON r.commitment_id = c.commitment_id
GROUP BY
    c.commitment_id,
    s.session_name,
    p.username,
    c.state,
    c.created_at,
    c.revealed_at;

-- ============================================================
-- SAMPLE ORGANIZATIONAL DATA
-- ============================================================

INSERT INTO participants (
    username,
    email,
    role
)
VALUES
    ('alice_committer', 'alice@example.org', 'COMMITTER'),
    ('bob_committer', 'bob@example.org', 'COMMITTER'),
    ('charlie_verifier', 'charlie@example.org', 'VERIFIER'),
    ('diana_auditor', 'diana@example.org', 'AUDITOR'),
    ('admin_operator', 'admin@example.org', 'ADMINISTRATOR');

INSERT INTO commitment_sessions (
    session_name,
    context,
    description,
    opens_at,
    closes_at,
    maximum_commitments,
    created_by
)
VALUES
    (
        'Sealed Auction 2026',
        'auction-round-2026',
        'Confidential sealed-bid commitment session.',
        NOW() - INTERVAL '1 hour',
        NOW() + INTERVAL '1 day',
        1000,
        5
    ),
    (
        'Research Voting Round',
        'research-election-2026',
        'Commit-reveal voting experiment.',
        NOW() - INTERVAL '1 hour',
        NOW() + INTERVAL '1 day',
        500,
        5
    );

-- ============================================================
-- COMMITMENT CREATION
-- ============================================================

/*
 * Nonces are supplied by the trusted client.
 * In production, generate them using a cryptographically secure
 * random generator and never expose them before revelation.
 */

DO $$
DECLARE
    v_nonce_alice BYTEA := decode(repeat('a1', 32), 'hex');
    v_nonce_bob BYTEA := decode(repeat('b2', 32), 'hex');
    v_nonce_vote BYTEA := decode(repeat('c3', 32), 'hex');
    v_commitment UUID;
BEGIN
    v_commitment := create_commitment(
        1,
        1,
        'BID:125000',
        v_nonce_alice
    );

    RAISE NOTICE 'Alice commitment: %', v_commitment;

    v_commitment := create_commitment(
        1,
        2,
        'BID:150000',
        v_nonce_bob
    );

    RAISE NOTICE 'Bob commitment: %', v_commitment;

    v_commitment := create_commitment(
        2,
        1,
        'VOTE:CANDIDATE_A',
        v_nonce_vote
    );

    RAISE NOTICE 'Voting commitment: %', v_commitment;
END;
$$;

-- ============================================================
-- RETRIEVAL
-- ============================================================

SELECT
    commitment_id,
    session_id,
    participant_id,
    encode(commitment_hash, 'hex') AS commitment_digest,
    state,
    created_at,
    expires_at
FROM commitments
ORDER BY created_at;

-- ============================================================
-- SUCCESSFUL REVEAL
-- ============================================================

SELECT verify_reveal(
    commitment_id,
    'BID:125000',
    decode(repeat('a1', 32), 'hex'),
    3
)
FROM commitments
WHERE session_id = 1
  AND participant_id = 1;

-- ============================================================
-- FAILED REVEAL: MODIFIED MESSAGE
-- ============================================================

SELECT verify_reveal(
    commitment_id,
    'BID:999999',
    decode(repeat('b2', 32), 'hex'),
    3
)
FROM commitments
WHERE session_id = 1
  AND participant_id = 2;

-- ============================================================
-- VALIDATION: DOMAIN SEPARATION
-- ============================================================

SELECT
    calculate_commitment(
        'auction-round-2026',
        'BID:100',
        decode(repeat('11', 32), 'hex')
    ) =
    calculate_commitment(
        'research-election-2026',
        'BID:100',
        decode(repeat('11', 32), 'hex')
    ) AS contexts_produce_same_digest;

-- Expected result: false.

-- ============================================================
-- AGGREGATION
-- ============================================================

SELECT *
FROM commitment_session_report
ORDER BY session_id;

-- ============================================================
-- VERIFICATION REPORT
-- ============================================================

SELECT *
FROM commitment_verification_report
ORDER BY created_at DESC;

-- ============================================================
-- FAILURE ANALYSIS
-- ============================================================

SELECT
    commitment_id,
    submitted_by,
    result,
    failure_reason,
    submitted_at
FROM reveal_submissions
WHERE result = 'INVALID'
ORDER BY submitted_at DESC;

-- ============================================================
-- WORKFLOW PROCESSING
-- ============================================================

CALL expire_commitments();

SELECT
    state,
    COUNT(*) AS record_count
FROM commitments
GROUP BY state
ORDER BY state;

-- ============================================================
-- AUDIT REPORT
-- ============================================================

SELECT
    a.audit_id,
    a.commitment_id,
    p.username,
    a.action,
    a.details,
    a.occurred_at
FROM commitment_audit a
LEFT JOIN participants p
    ON p.participant_id = a.participant_id
ORDER BY a.occurred_at DESC;

-- ============================================================
-- TRANSACTION EXAMPLE
-- ============================================================

/*
 * A failed transaction must roll back its database changes.
 * The following transaction demonstrates explicit boundaries.
 */

BEGIN;

UPDATE participants
SET active = TRUE
WHERE participant_id = 1;

SAVEPOINT participant_update;

UPDATE participants
SET active = FALSE
WHERE participant_id = 2;

ROLLBACK TO SAVEPOINT participant_update;

COMMIT;

-- ============================================================
-- DATABASE SECURITY NOTES
-- ============================================================

/*
 * Production deployment requirements:
 *
 * 1. Restrict access to commitment and audit tables.
 * 2. Do not store secret nonces in the public commitment table.
 * 3. Store nonce material separately under controlled encryption.
 * 4. Restrict direct UPDATE and DELETE privileges.
 * 5. Expose creation and verification through controlled services.
 * 6. Use TLS for client-server communication.
 * 7. Use transactions and appropriate row locks.
 * 8. Keep database audit records in protected storage.
 * 9. Use independent verification where required.
 * 10. Avoid treating a database administrator as an untrusted
 *     party unless the audit architecture addresses that threat.
 *
 * SHA-256 alone does not provide hiding if the message has low
 * entropy and the nonce is predictable or disclosed.
 */
