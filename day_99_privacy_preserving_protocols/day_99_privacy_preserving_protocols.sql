/*
 * PRIVACY-PRESERVING PROTOCOLS
 *
 * PostgreSQL 15+
 *
 * Relational model for:
 * - Participant identities and pseudonyms
 * - Consent records and withdrawal
 * - Protocol sessions
 * - Clipped contributions
 * - Secure aggregation metadata
 * - Differential privacy policies
 * - Privacy-budget reservations
 * - Release records
 * - Audit events
 * - Cohort eligibility
 *
 * The database does not implement cryptographic secure aggregation.
 * Raw contributions are restricted from ordinary reporting.
 *
 * Execute as a database owner in a dedicated database.
 */

BEGIN;

CREATE SCHEMA IF NOT EXISTS privacy_protocol;

SET search_path TO privacy_protocol, public;

-- ============================================================
-- DOMAIN TYPES
-- ============================================================

CREATE TYPE consent_status AS ENUM (
    'GRANTED',
    'WITHDRAWN',
    'NOT_GRANTED'
);

CREATE TYPE session_status AS ENUM (
    'CREATED',
    'COLLECTING',
    'AGGREGATED',
    'RELEASED',
    'ABORTED'
);

CREATE TYPE release_status AS ENUM (
    'RESERVED',
    'COMPLETED',
    'CANCELLED'
);

-- ============================================================
-- PARTICIPANTS
-- ============================================================

CREATE TABLE participants (
    participant_id UUID PRIMARY KEY DEFAULT gen_random_uuid(),

    pseudonym_hash CHAR(64) NOT NULL UNIQUE,

    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),

    active BOOLEAN NOT NULL DEFAULT TRUE,

    CHECK (pseudonym_hash ~ '^[0-9a-f]{64}$')
);

CREATE TABLE consent_records (
    consent_id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,

    participant_id UUID NOT NULL
        REFERENCES participants(participant_id),

    purpose VARCHAR(120) NOT NULL,

    status consent_status NOT NULL,

    policy_version VARCHAR(40) NOT NULL,

    granted_at TIMESTAMPTZ,

    withdrawn_at TIMESTAMPTZ,

    recorded_at TIMESTAMPTZ NOT NULL DEFAULT now(),

    CHECK (
        (status = 'GRANTED' AND granted_at IS NOT NULL
            AND withdrawn_at IS NULL)
        OR
        (status = 'WITHDRAWN' AND withdrawn_at IS NOT NULL)
        OR
        (status = 'NOT_GRANTED')
    )
);

-- One current consent decision per participant and purpose.
CREATE UNIQUE INDEX uq_current_consent
ON consent_records(participant_id, purpose)
WHERE status IN ('GRANTED', 'NOT_GRANTED');

CREATE INDEX idx_consent_participant
ON consent_records(participant_id, recorded_at DESC);

-- ============================================================
-- PRIVACY POLICIES
-- ============================================================

CREATE TABLE privacy_policies (
    policy_id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,

    policy_name VARCHAR(120) NOT NULL UNIQUE,

    minimum_participants INTEGER NOT NULL,

    clipping_bound NUMERIC(18, 6) NOT NULL,

    epsilon NUMERIC(12, 8) NOT NULL,

    delta NUMERIC(18, 12) NOT NULL DEFAULT 0,

    maximum_budget NUMERIC(12, 8) NOT NULL,

    active BOOLEAN NOT NULL DEFAULT TRUE,

    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),

    CHECK (minimum_participants >= 2),
    CHECK (clipping_bound > 0),
    CHECK (epsilon > 0),
    CHECK (delta >= 0 AND delta < 1),
    CHECK (maximum_budget >= epsilon)
);

-- ============================================================
-- PROTOCOL SESSIONS
-- ============================================================

CREATE TABLE protocol_sessions (
    session_id UUID PRIMARY KEY DEFAULT gen_random_uuid(),

    session_name VARCHAR(150) NOT NULL,

    purpose VARCHAR(120) NOT NULL,

    policy_id BIGINT NOT NULL
        REFERENCES privacy_policies(policy_id),

    status session_status NOT NULL DEFAULT 'CREATED',

    registered_count INTEGER NOT NULL DEFAULT 0,

    contribution_count INTEGER NOT NULL DEFAULT 0,

    aggregate_value NUMERIC(24, 6),

    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),

    aggregated_at TIMESTAMPTZ,

    released_at TIMESTAMPTZ,

    CHECK (registered_count >= 0),
    CHECK (contribution_count >= 0),
    CHECK (contribution_count <= registered_count),

    CHECK (
        status <> 'AGGREGATED'
        OR aggregate_value IS NOT NULL
    ),

    CHECK (
        status <> 'RELEASED'
        OR released_at IS NOT NULL
    )
);

CREATE INDEX idx_sessions_status
ON protocol_sessions(status, created_at DESC);

CREATE INDEX idx_sessions_policy
ON protocol_sessions(policy_id, status);

-- ============================================================
-- SESSION PARTICIPANTS
-- ============================================================

CREATE TABLE session_participants (
    session_id UUID NOT NULL
        REFERENCES protocol_sessions(session_id),

    participant_id UUID NOT NULL
        REFERENCES participants(participant_id),

    consent_id BIGINT NOT NULL
        REFERENCES consent_records(consent_id),

    registered_at TIMESTAMPTZ NOT NULL DEFAULT now(),

    PRIMARY KEY (session_id, participant_id),

    UNIQUE (session_id, participant_id, consent_id)
);

CREATE INDEX idx_session_participants_participant
ON session_participants(participant_id, session_id);

-- ============================================================
-- CONTRIBUTIONS
-- ============================================================

CREATE TABLE contributions (
    contribution_id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,

    session_id UUID NOT NULL,

    participant_id UUID NOT NULL,

    consent_id BIGINT NOT NULL,

    raw_value NUMERIC(24, 8) NOT NULL,

    clipped_value NUMERIC(24, 8) NOT NULL,

    submitted_at TIMESTAMPTZ NOT NULL DEFAULT now(),

    FOREIGN KEY (session_id, participant_id, consent_id)
        REFERENCES session_participants(
            session_id,
            participant_id,
            consent_id
        ),

    UNIQUE (session_id, participant_id),

    CHECK (raw_value BETWEEN -1e15 AND 1e15)
);

CREATE INDEX idx_contributions_session
ON contributions(session_id, submitted_at);

-- ============================================================
-- PRIVACY BUDGET ACCOUNTING
-- ============================================================

CREATE TABLE privacy_budget_accounts (
    account_id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,

    scope_key VARCHAR(150) NOT NULL UNIQUE,

    maximum_epsilon NUMERIC(12, 8) NOT NULL,

    spent_epsilon NUMERIC(12, 8) NOT NULL DEFAULT 0,

    CHECK (maximum_epsilon > 0),

    CHECK (
        spent_epsilon >= 0
        AND spent_epsilon <= maximum_epsilon
    )
);

CREATE TABLE privacy_budget_reservations (
    reservation_id UUID PRIMARY KEY DEFAULT gen_random_uuid(),

    account_id BIGINT NOT NULL
        REFERENCES privacy_budget_accounts(account_id),

    session_id UUID NOT NULL UNIQUE
        REFERENCES protocol_sessions(session_id),

    epsilon NUMERIC(12, 8) NOT NULL,

    status release_status NOT NULL DEFAULT 'RESERVED',

    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),

    completed_at TIMESTAMPTZ,

    CHECK (epsilon > 0)
);

CREATE INDEX idx_budget_reservations_account
ON privacy_budget_reservations(account_id, created_at DESC);

-- ============================================================
-- RELEASES
-- ============================================================

CREATE TABLE privacy_releases (
    release_id UUID PRIMARY KEY DEFAULT gen_random_uuid(),

    session_id UUID NOT NULL UNIQUE
        REFERENCES protocol_sessions(session_id),

    reservation_id UUID NOT NULL UNIQUE
        REFERENCES privacy_budget_reservations(reservation_id),

    noisy_sum NUMERIC(24, 8) NOT NULL,

    epsilon NUMERIC(12, 8) NOT NULL,

    delta NUMERIC(18, 12) NOT NULL,

    cohort_size INTEGER NOT NULL,

    released_at TIMESTAMPTZ NOT NULL DEFAULT now(),

    CHECK (epsilon > 0),
    CHECK (delta >= 0 AND delta < 1),
    CHECK (cohort_size >= 2)
);

CREATE INDEX idx_releases_date
ON privacy_releases(released_at DESC);

-- ============================================================
-- AUDIT EVENTS
-- ============================================================

CREATE TABLE protocol_audit (
    audit_id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,

    session_id UUID REFERENCES protocol_sessions(session_id),

    event_type VARCHAR(80) NOT NULL,

    actor_type VARCHAR(40) NOT NULL,

    event_metadata JSONB NOT NULL DEFAULT '{}'::jsonb,

    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),

    CHECK (jsonb_typeof(event_metadata) = 'object')
);

CREATE INDEX idx_audit_session_time
ON protocol_audit(session_id, created_at DESC);

-- ============================================================
-- CONSENT VALIDATION FUNCTION
-- ============================================================

CREATE OR REPLACE FUNCTION validate_contribution_consent()
RETURNS TRIGGER
LANGUAGE plpgsql
AS $$
DECLARE
    v_status consent_status;
    v_purpose VARCHAR(120);
    v_session_purpose VARCHAR(120);
BEGIN
    SELECT c.status, c.purpose
    INTO v_status, v_purpose
    FROM consent_records c
    WHERE c.consent_id = NEW.consent_id
      AND c.participant_id = NEW.participant_id;

    IF NOT FOUND OR v_status <> 'GRANTED' THEN
        RAISE EXCEPTION
            'Contribution rejected: valid consent is required';
    END IF;

    SELECT purpose
    INTO v_session_purpose
    FROM protocol_sessions
    WHERE session_id = NEW.session_id;

    IF v_purpose <> v_session_purpose THEN
        RAISE EXCEPTION
            'Consent purpose does not match session purpose';
    END IF;

    RETURN NEW;
END;
$$;

CREATE TRIGGER trg_validate_contribution_consent
BEFORE INSERT ON contributions
FOR EACH ROW
EXECUTE FUNCTION validate_contribution_consent();

-- ============================================================
-- CONTRIBUTION CLIPPING AND SESSION VALIDATION
-- ============================================================

CREATE OR REPLACE FUNCTION validate_and_clip_contribution()
RETURNS TRIGGER
LANGUAGE plpgsql
AS $$
DECLARE
    v_status session_status;
    v_bound NUMERIC(18, 6);
BEGIN
    SELECT s.status, p.clipping_bound
    INTO v_status, v_bound
    FROM protocol_sessions s
    JOIN privacy_policies p
      ON p.policy_id = s.policy_id
    WHERE s.session_id = NEW.session_id
    FOR UPDATE OF s;

    IF NOT FOUND OR v_status <> 'COLLECTING' THEN
        RAISE EXCEPTION
            'Session is not accepting contributions';
    END IF;

    NEW.clipped_value :=
        LEAST(v_bound, GREATEST(-v_bound, NEW.raw_value));

    UPDATE protocol_sessions
    SET contribution_count = contribution_count + 1
    WHERE session_id = NEW.session_id;

    RETURN NEW;
END;
$$;

CREATE TRIGGER trg_clip_contribution
BEFORE INSERT ON contributions
FOR EACH ROW
EXECUTE FUNCTION validate_and_clip_contribution();

-- ============================================================
-- REGISTRATION PROCEDURE
-- ============================================================

CREATE OR REPLACE PROCEDURE register_participant(
    p_session UUID,
    p_participant UUID,
    p_consent BIGINT
)
LANGUAGE plpgsql
AS $$
DECLARE
    v_status session_status;
    v_consent_status consent_status;
    v_consent_purpose VARCHAR(120);
    v_session_purpose VARCHAR(120);
BEGIN
    SELECT status, purpose
    INTO v_status, v_session_purpose
    FROM protocol_sessions
    WHERE session_id = p_session
    FOR UPDATE;

    IF NOT FOUND OR v_status NOT IN ('CREATED', 'COLLECTING') THEN
        RAISE EXCEPTION 'Session cannot accept registrations';
    END IF;

    SELECT status, purpose
    INTO v_consent_status, v_consent_purpose
    FROM consent_records
    WHERE consent_id = p_consent
      AND participant_id = p_participant;

    IF NOT FOUND OR v_consent_status <> 'GRANTED' THEN
        RAISE EXCEPTION 'Participant consent is not active';
    END IF;

    IF v_consent_purpose <> v_session_purpose THEN
        RAISE EXCEPTION 'Consent purpose mismatch';
    END IF;

    INSERT INTO session_participants(
        session_id,
        participant_id,
        consent_id
    )
    VALUES (
        p_session,
        p_participant,
        p_consent
    );

    UPDATE protocol_sessions
    SET status = 'COLLECTING',
        registered_count = registered_count + 1
    WHERE session_id = p_session;

    INSERT INTO protocol_audit(
        session_id,
        event_type,
        actor_type,
        event_metadata
    )
    VALUES (
        p_session,
        'PARTICIPANT_REGISTERED',
        'SYSTEM',
        jsonb_build_object('participant', p_participant)
    );
END;
$$;

-- ============================================================
-- COHORT ELIGIBILITY
-- ============================================================

CREATE OR REPLACE FUNCTION check_cohort_eligibility(
    p_session UUID
)
RETURNS TABLE (
    required_count INTEGER,
    registered INTEGER,
    submitted INTEGER,
    eligible BOOLEAN
)
LANGUAGE sql
STABLE
AS $$
    SELECT
        pp.minimum_participants,
        COUNT(DISTINCT sp.participant_id)::INTEGER,
        COUNT(DISTINCT c.participant_id)::INTEGER,
        COUNT(DISTINCT c.participant_id)
            >= pp.minimum_participants
    FROM protocol_sessions s
    JOIN privacy_policies pp
      ON pp.policy_id = s.policy_id
    LEFT JOIN session_participants sp
      ON sp.session_id = s.session_id
    LEFT JOIN contributions c
      ON c.session_id = s.session_id
    WHERE s.session_id = p_session
    GROUP BY pp.minimum_participants;
$$;

-- ============================================================
-- AGGREGATION PROCEDURE
-- ============================================================

CREATE OR REPLACE PROCEDURE aggregate_session(
    p_session UUID
)
LANGUAGE plpgsql
AS $$
DECLARE
    v_status session_status;
    v_required INTEGER;
    v_submitted INTEGER;
    v_sum NUMERIC(24, 8);
BEGIN
    SELECT s.status,
           p.minimum_participants
    INTO v_status, v_required
    FROM protocol_sessions s
    JOIN privacy_policies p
      ON p.policy_id = s.policy_id
    WHERE s.session_id = p_session
    FOR UPDATE OF s;

    IF NOT FOUND OR v_status <> 'COLLECTING' THEN
        RAISE EXCEPTION 'Invalid aggregation state';
    END IF;

    SELECT COUNT(*), COALESCE(SUM(clipped_value), 0)
    INTO v_submitted, v_sum
    FROM contributions
    WHERE session_id = p_session;

    IF v_submitted < v_required THEN
        RAISE EXCEPTION
            'Minimum cohort not met: required %, received %',
            v_required, v_submitted;
    END IF;

    UPDATE protocol_sessions
    SET status = 'AGGREGATED',
        aggregate_value = v_sum,
        aggregated_at = now()
    WHERE session_id = p_session;

    INSERT INTO protocol_audit(
        session_id,
        event_type,
        actor_type,
        event_metadata
    )
    VALUES (
        p_session,
        'AGGREGATION_COMPLETED',
        'SYSTEM',
        jsonb_build_object('cohort_size', v_submitted)
    );
END;
$$;

-- ============================================================
-- PRIVACY BUDGET RESERVATION
-- ============================================================

CREATE OR REPLACE FUNCTION reserve_privacy_budget(
    p_account BIGINT,
    p_session UUID,
    p_epsilon NUMERIC
)
RETURNS UUID
LANGUAGE plpgsql
AS $$
DECLARE
    v_reservation UUID;
BEGIN
    IF p_epsilon <= 0 THEN
        RAISE EXCEPTION 'Epsilon must be positive';
    END IF;

    UPDATE privacy_budget_accounts
    SET spent_epsilon = spent_epsilon + p_epsilon
    WHERE account_id = p_account
      AND spent_epsilon + p_epsilon <= maximum_epsilon;

    IF NOT FOUND THEN
        RAISE EXCEPTION 'Privacy budget exhausted or account missing';
    END IF;

    INSERT INTO privacy_budget_reservations(
        account_id,
        session_id,
        epsilon
    )
    VALUES (
        p_account,
        p_session,
        p_epsilon
    )
    RETURNING reservation_id INTO v_reservation;

    RETURN v_reservation;
END;
$$;

-- ============================================================
-- RELEASE PROCEDURE
-- ============================================================

CREATE OR REPLACE PROCEDURE complete_privacy_release(
    p_session UUID,
    p_reservation UUID,
    p_noisy_sum NUMERIC,
    p_delta NUMERIC
)
LANGUAGE plpgsql
AS $$
DECLARE
    v_status session_status;
    v_cohort INTEGER;
    v_epsilon NUMERIC;
    v_reservation_status release_status;
BEGIN
    SELECT status
    INTO v_status
    FROM protocol_sessions
    WHERE session_id = p_session
    FOR UPDATE;

    IF NOT FOUND OR v_status <> 'AGGREGATED' THEN
        RAISE EXCEPTION 'Session is not ready for release';
    END IF;

    SELECT epsilon, status
    INTO v_epsilon, v_reservation_status
    FROM privacy_budget_reservations
    WHERE reservation_id = p_reservation
      AND session_id = p_session
    FOR UPDATE;

    IF NOT FOUND OR v_reservation_status <> 'RESERVED' THEN
        RAISE EXCEPTION 'Valid budget reservation required';
    END IF;

    IF p_delta < 0 OR p_delta >= 1 THEN
        RAISE EXCEPTION 'Invalid delta';
    END IF;

    SELECT contribution_count
    INTO v_cohort
    FROM protocol_sessions
    WHERE session_id = p_session;

    INSERT INTO privacy_releases(
        session_id,
        reservation_id,
        noisy_sum,
        epsilon,
        delta,
        cohort_size
    )
    VALUES (
        p_session,
        p_reservation,
        p_noisy_sum,
        v_epsilon,
        p_delta,
        v_cohort
    );

    UPDATE privacy_budget_reservations
    SET status = 'COMPLETED',
        completed_at = now()
    WHERE reservation_id = p_reservation;

    UPDATE protocol_sessions
    SET status = 'RELEASED',
        released_at = now()
    WHERE session_id = p_session;

    INSERT INTO protocol_audit(
        session_id,
        event_type,
        actor_type,
        event_metadata
    )
    VALUES (
        p_session,
        'PRIVACY_RELEASE_COMPLETED',
        'SYSTEM',
        jsonb_build_object(
            'epsilon', v_epsilon,
            'delta', p_delta,
            'cohort_size', v_cohort
        )
    );
END;
$$;

-- ============================================================
-- REPORTING VIEWS
-- ============================================================

CREATE OR REPLACE VIEW v_session_privacy_report AS
SELECT
    s.session_id,
    s.session_name,
    s.purpose,
    s.status,
    s.registered_count,
    s.contribution_count,
    p.minimum_participants,
    p.epsilon AS policy_epsilon,
    p.delta AS policy_delta,
    CASE
        WHEN s.contribution_count >= p.minimum_participants
        THEN TRUE
        ELSE FALSE
    END AS cohort_eligible,
    s.created_at,
    s.released_at
FROM protocol_sessions s
JOIN privacy_policies p
  ON p.policy_id = s.policy_id;

CREATE OR REPLACE VIEW v_privacy_budget_report AS
SELECT
    account_id,
    scope_key,
    maximum_epsilon,
    spent_epsilon,
    maximum_epsilon - spent_epsilon AS remaining_epsilon,
    ROUND(
        100 * spent_epsilon / maximum_epsilon,
        2
    ) AS percentage_consumed
FROM privacy_budget_accounts;

CREATE OR REPLACE VIEW v_release_report AS
SELECT
    r.release_id,
    r.session_id,
    s.session_name,
    r.noisy_sum,
    r.epsilon,
    r.delta,
    r.cohort_size,
    r.released_at
FROM privacy_releases r
JOIN protocol_sessions s
  ON s.session_id = r.session_id;

-- ============================================================
-- SAMPLE DATA
-- ============================================================

INSERT INTO privacy_policies(
    policy_name,
    minimum_participants,
    clipping_bound,
    epsilon,
    delta,
    maximum_budget
)
VALUES
(
    'STRICT_ANALYTICS',
    3,
    10,
    0.5,
    0,
    1.5
),
(
    'RESEARCH_ANALYTICS',
    5,
    20,
    0.25,
    0.000001,
    2.0
);

INSERT INTO privacy_budget_accounts(
    scope_key,
    maximum_epsilon
)
VALUES
('research-unit-01', 2.0),
('analytics-unit-01', 1.5);

INSERT INTO participants(pseudonym_hash)
VALUES
(md5('participant-01') || md5('participant-01')),
(md5('participant-02') || md5('participant-02')),
(md5('participant-03') || md5('participant-03')),
(md5('participant-04') || md5('participant-04')),
(md5('participant-05') || md5('participant-05')),
(md5('participant-06') || md5('participant-06'));

INSERT INTO consent_records(
    participant_id,
    purpose,
    status,
    policy_version,
    granted_at
)
SELECT
    participant_id,
    'AGGREGATE_ANALYTICS',
    'GRANTED',
    '1.0',
    now()
FROM participants
WHERE active = TRUE;

-- A participant with withdrawn consent.
INSERT INTO consent_records(
    participant_id,
    purpose,
    status,
    policy_version,
    withdrawn_at
)
SELECT
    participant_id,
    'RESEARCH_ANALYTICS',
    'WITHDRAWN',
    '1.0',
    now()
FROM participants
ORDER BY created_at
LIMIT 1;

INSERT INTO protocol_sessions(
    session_name,
    purpose,
    policy_id
)
VALUES
(
    'Workforce Aggregate Metrics',
    'AGGREGATE_ANALYTICS',
    (SELECT policy_id
     FROM privacy_policies
     WHERE policy_name = 'STRICT_ANALYTICS')
),
(
    'Research Cohort Experiment',
    'RESEARCH_ANALYTICS',
    (SELECT policy_id
     FROM privacy_policies
     WHERE policy_name = 'RESEARCH_ANALYTICS')
);

-- Register five consenting participants in the valid session.
CALL register_participant(
    (SELECT session_id
     FROM protocol_sessions
     WHERE session_name = 'Workforce Aggregate Metrics'),
    (SELECT participant_id FROM participants ORDER BY created_at LIMIT 1 OFFSET 1),
    (SELECT consent_id FROM consent_records
     WHERE participant_id = (
         SELECT participant_id FROM participants
         ORDER BY created_at LIMIT 1 OFFSET 1
     )
     AND purpose = 'AGGREGATE_ANALYTICS')
);

CALL register_participant(
    (SELECT session_id FROM protocol_sessions
     WHERE session_name = 'Workforce Aggregate Metrics'),
    (SELECT participant_id FROM participants ORDER BY created_at LIMIT 1 OFFSET 2),
    (SELECT consent_id FROM consent_records
     WHERE participant_id = (
         SELECT participant_id FROM participants
         ORDER BY created_at LIMIT 1 OFFSET 2
     )
     AND purpose = 'AGGREGATE_ANALYTICS')
);

CALL register_participant(
    (SELECT session_id FROM protocol_sessions
     WHERE session_name = 'Workforce Aggregate Metrics'),
    (SELECT participant_id FROM participants ORDER BY created_at LIMIT 1 OFFSET 3),
    (SELECT consent_id FROM consent_records
     WHERE participant_id = (
         SELECT participant_id FROM participants
         ORDER BY created_at LIMIT 1 OFFSET 3
     )
     AND purpose = 'AGGREGATE_ANALYTICS')
);

CALL register_participant(
    (SELECT session_id FROM protocol_sessions
     WHERE session_name = 'Workforce Aggregate Metrics'),
    (SELECT participant_id FROM participants ORDER BY created_at LIMIT 1 OFFSET 4),
    (SELECT consent_id FROM consent_records
     WHERE participant_id = (
         SELECT participant_id FROM participants
         ORDER BY created_at LIMIT 1 OFFSET 4
     )
     AND purpose = 'AGGREGATE_ANALYTICS')
);

-- Submit contributions. Clipping is enforced by the trigger.
INSERT INTO contributions(
    session_id,
    participant_id,
    consent_id,
    raw_value,
    clipped_value
)
SELECT
    sp.session_id,
    sp.participant_id,
    sp.consent_id,
    CASE
        WHEN ROW_NUMBER() OVER (ORDER BY sp.participant_id) = 1
            THEN 4.5
        WHEN ROW_NUMBER() OVER (ORDER BY sp.participant_id) = 2
            THEN 8.2
        WHEN ROW_NUMBER() OVER (ORDER BY sp.participant_id) = 3
            THEN 12.0
        ELSE -3.0
    END,
    0
FROM session_participants sp
JOIN protocol_sessions s
  ON s.session_id = sp.session_id
WHERE s.session_name = 'Workforce Aggregate Metrics';

-- ============================================================
-- WORKFLOW EXECUTION
-- ============================================================

CALL aggregate_session(
    (SELECT session_id
     FROM protocol_sessions
     WHERE session_name = 'Workforce Aggregate Metrics')
);

-- Reserve the policy epsilon against an account.
-- The application must calculate noise using an approved DP library.
SELECT reserve_privacy_budget(
    (SELECT account_id
     FROM privacy_budget_accounts
     WHERE scope_key = 'analytics-unit-01'),
    (SELECT session_id
     FROM protocol_sessions
     WHERE session_name = 'Workforce Aggregate Metrics'),
    0.5
) AS reservation_id
\gset

-- Demonstration only: this is a supplied noisy result.
-- SQL does not implement a secure random Laplace mechanism.
CALL complete_privacy_release(
    (SELECT session_id
     FROM protocol_sessions
     WHERE session_name = 'Workforce Aggregate Metrics'),
    :'reservation_id'::UUID,
    15.375,
    0
);

-- ============================================================
-- RETRIEVAL AND VALIDATION QUERIES
-- ============================================================

-- 1. Session lifecycle and eligibility.
SELECT *
FROM v_session_privacy_report
ORDER BY created_at DESC;

-- 2. Cohort eligibility for an individual session.
SELECT *
FROM check_cohort_eligibility(
    (SELECT session_id
     FROM protocol_sessions
     WHERE session_name = 'Workforce Aggregate Metrics')
);

-- 3. Privacy budget consumption.
SELECT *
FROM v_privacy_budget_report;

-- 4. Released aggregates.
SELECT *
FROM v_release_report;

-- 5. Contribution clipping verification.
SELECT
    session_id,
    COUNT(*) AS contributions,
    MIN(clipped_value) AS minimum_clipped_value,
    MAX(clipped_value) AS maximum_clipped_value,
    SUM(clipped_value) AS aggregate_sum
FROM contributions
GROUP BY session_id;

-- 6. Consent state by purpose.
SELECT
    purpose,
    status,
    COUNT(*) AS participant_count
FROM consent_records
GROUP BY purpose, status
ORDER BY purpose, status;

-- 7. Audit trail.
SELECT
    session_id,
    event_type,
    actor_type,
    event_metadata,
    created_at
FROM protocol_audit
ORDER BY created_at DESC;

-- 8. Release epsilon expenditure.
SELECT
    account_id,
    SUM(epsilon) AS completed_release_epsilon
FROM privacy_budget_reservations
WHERE status = 'COMPLETED'
GROUP BY account_id;

-- ============================================================
-- FAILURE CASES
-- ============================================================

-- This query identifies sessions below their minimum cohort.
SELECT
    s.session_id,
    s.session_name,
    p.minimum_participants,
    s.contribution_count
FROM protocol_sessions s
JOIN privacy_policies p
  ON p.policy_id = s.policy_id
WHERE s.contribution_count < p.minimum_participants;

-- Withdrawn participants must not submit new contributions.
-- The consent trigger rejects such submissions.

-- A second release reservation for the same session is rejected
-- by the UNIQUE constraint on privacy_budget_reservations.session_id.

-- A second release for the same session is rejected
-- by the UNIQUE constraint on privacy_releases.session_id.

COMMIT;
