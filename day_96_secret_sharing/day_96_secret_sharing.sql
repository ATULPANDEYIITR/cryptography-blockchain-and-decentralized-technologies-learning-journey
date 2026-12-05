/*
===============================================================================
SHAMIR SECRET SHARING - POSTGRESQL IMPLEMENTATION
===============================================================================

Domain:
    Threshold-based secret distribution and reconstruction.

Cryptographic model:
    Shamir's Secret Sharing over the prime field F_p.

    p = 2147483647

    Polynomial:
        f(x) = a0 + a1*x + a2*x^2 + ... + a(t-1)*x^(t-1) mod p

    Secret:
        a0 = f(0)

    Reconstruction:
        Lagrange interpolation at x = 0.

Database responsibilities:
    - Repository and secret-session management.
    - Participant and custodian records.
    - Share storage.
    - Threshold enforcement.
    - Recovery authorization.
    - Recovery audit records.
    - Integrity constraints.
    - Reporting.

IMPORTANT:
    PostgreSQL NUMERIC provides exact arithmetic, but ordinary SQL
    execution is not a constant-time cryptographic environment.

    This script uses predetermined demonstration coefficients.
    Production coefficient generation must use a cryptographically
    secure application-side random source.

    Production share storage should use encryption at rest,
    strict row-level access controls, and independent custody.
===============================================================================
*/

BEGIN;

CREATE SCHEMA IF NOT EXISTS secret_management;

SET search_path TO secret_management, public;

-- ---------------------------------------------------------------------------
-- 1. FINITE FIELD
-- ---------------------------------------------------------------------------

CREATE OR REPLACE FUNCTION field_normalize(
    value NUMERIC
)
RETURNS NUMERIC
LANGUAGE SQL
IMMUTABLE
STRICT
PARALLEL SAFE
AS $$
    SELECT mod(mod(value, 2147483647) + 2147483647, 2147483647);
$$;

CREATE OR REPLACE FUNCTION field_add(
    a NUMERIC,
    b NUMERIC
)
RETURNS NUMERIC
LANGUAGE SQL
IMMUTABLE
STRICT
PARALLEL SAFE
AS $$
    SELECT field_normalize(a + b);
$$;

CREATE OR REPLACE FUNCTION field_multiply(
    a NUMERIC,
    b NUMERIC
)
RETURNS NUMERIC
LANGUAGE SQL
IMMUTABLE
STRICT
PARALLEL SAFE
AS $$
    SELECT field_normalize(a * b);
$$;

CREATE OR REPLACE FUNCTION field_subtract(
    a NUMERIC,
    b NUMERIC
)
RETURNS NUMERIC
LANGUAGE SQL
IMMUTABLE
STRICT
PARALLEL SAFE
AS $$
    SELECT field_normalize(a - b);
$$;

CREATE OR REPLACE FUNCTION field_power(
    base_value NUMERIC,
    exponent_value BIGINT
)
RETURNS NUMERIC
LANGUAGE plpgsql
IMMUTABLE
STRICT
PARALLEL SAFE
AS $$
DECLARE
    base NUMERIC;
    exponent BIGINT;
    result NUMERIC := 1;
BEGIN
    IF exponent_value < 0 THEN
        RAISE EXCEPTION 'Negative exponent is not supported';
    END IF;

    base := field_normalize(base_value);
    exponent := exponent_value;

    WHILE exponent > 0 LOOP

        IF mod(exponent, 2) = 1 THEN
            result := field_multiply(result, base);
        END IF;

        base := field_multiply(base, base);
        exponent := exponent / 2;

    END LOOP;

    RETURN result;
END;
$$;

CREATE OR REPLACE FUNCTION field_inverse(
    value NUMERIC
)
RETURNS NUMERIC
LANGUAGE plpgsql
IMMUTABLE
STRICT
PARALLEL SAFE
AS $$
BEGIN
    IF field_normalize(value) = 0 THEN
        RAISE EXCEPTION 'Zero has no multiplicative inverse';
    END IF;

    -- Fermat's little theorem.
    RETURN field_power(
        value,
        2147483645
    );
END;
$$;

-- ---------------------------------------------------------------------------
-- 2. ENUMERATIONS
-- ---------------------------------------------------------------------------

CREATE TYPE session_status AS ENUM (
    'CREATED',
    'DISTRIBUTED',
    'RECOVERY_REQUESTED',
    'RECOVERED',
    'FAILED',
    'REVOKED'
);

CREATE TYPE participant_role AS ENUM (
    'CUSTODIAN',
    'SECURITY_OFFICER',
    'ADMINISTRATOR',
    'AUDITOR'
);

CREATE TYPE recovery_status AS ENUM (
    'PENDING',
    'AUTHORIZED',
    'REJECTED',
    'COMPLETED',
    'FAILED'
);

CREATE TYPE coefficient_status AS ENUM (
    'ACTIVE',
    'RETIRED'
);

-- ---------------------------------------------------------------------------
-- 3. REPOSITORY AND SECRET MANAGEMENT TABLES
-- ---------------------------------------------------------------------------

CREATE TABLE repositories (
    repository_id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    repository_name VARCHAR(150) NOT NULL UNIQUE,
    owner_name VARCHAR(100) NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,
    active BOOLEAN NOT NULL DEFAULT TRUE
);

CREATE TABLE participants (
    participant_id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    participant_name VARCHAR(100) NOT NULL,
    role participant_role NOT NULL,
    organization_unit VARCHAR(100) NOT NULL,
    active BOOLEAN NOT NULL DEFAULT TRUE,
    created_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,
    UNIQUE (participant_name, organization_unit)
);

CREATE TABLE sharing_sessions (
    session_id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    repository_id BIGINT NOT NULL
        REFERENCES repositories(repository_id),
    session_name VARCHAR(150) NOT NULL UNIQUE,
    secret_description VARCHAR(250) NOT NULL,
    threshold INTEGER NOT NULL,
    participant_count INTEGER NOT NULL,
    field_prime NUMERIC(20, 0) NOT NULL DEFAULT 2147483647,
    status session_status NOT NULL DEFAULT 'CREATED',
    created_by BIGINT NOT NULL
        REFERENCES participants(participant_id),
    created_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,
    expires_at TIMESTAMPTZ,
    CHECK (threshold >= 2),
    CHECK (participant_count >= threshold),
    CHECK (field_prime = 2147483647),
    CHECK (expires_at IS NULL OR expires_at > created_at)
);

CREATE TABLE session_participants (
    session_id BIGINT NOT NULL
        REFERENCES sharing_sessions(session_id),
    participant_id BIGINT NOT NULL
        REFERENCES participants(participant_id),
    assigned_x NUMERIC(20, 0) NOT NULL,
    assigned_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,
    PRIMARY KEY (session_id, participant_id),
    UNIQUE (session_id, assigned_x),
    CHECK (assigned_x > 0),
    CHECK (assigned_x < 2147483647)
);

-- Share values are separate from participant assignments.
CREATE TABLE secret_shares (
    share_id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    session_id BIGINT NOT NULL,
    participant_id BIGINT NOT NULL,
    x_coordinate NUMERIC(20, 0) NOT NULL,
    y_coordinate NUMERIC(20, 0) NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,

    FOREIGN KEY (session_id, participant_id)
        REFERENCES session_participants(session_id, participant_id),

    UNIQUE (session_id, x_coordinate),
    UNIQUE (session_id, participant_id),

    CHECK (x_coordinate > 0),
    CHECK (x_coordinate < 2147483647),
    CHECK (y_coordinate >= 0),
    CHECK (y_coordinate < 2147483647)
);

CREATE TABLE recovery_requests (
    recovery_id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    session_id BIGINT NOT NULL
        REFERENCES sharing_sessions(session_id),
    requested_by BIGINT NOT NULL
        REFERENCES participants(participant_id),
    status recovery_status NOT NULL DEFAULT 'PENDING',
    required_shares INTEGER NOT NULL,
    submitted_shares INTEGER NOT NULL DEFAULT 0,
    requested_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,
    completed_at TIMESTAMPTZ,
    CHECK (required_shares >= 2),
    CHECK (submitted_shares >= 0)
);

CREATE TABLE recovery_approvals (
    recovery_id BIGINT NOT NULL
        REFERENCES recovery_requests(recovery_id),
    participant_id BIGINT NOT NULL
        REFERENCES participants(participant_id),
    approved BOOLEAN NOT NULL,
    decision_reason VARCHAR(300),
    decided_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,
    PRIMARY KEY (recovery_id, participant_id)
);

CREATE TABLE recovery_submissions (
    recovery_id BIGINT NOT NULL
        REFERENCES recovery_requests(recovery_id),
    participant_id BIGINT NOT NULL,
    session_id BIGINT NOT NULL,
    submitted_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,

    PRIMARY KEY (recovery_id, participant_id),

    FOREIGN KEY (session_id, participant_id)
        REFERENCES secret_shares(session_id, participant_id)
);

CREATE TABLE recovery_audit (
    audit_id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    recovery_id BIGINT
        REFERENCES recovery_requests(recovery_id),
    session_id BIGINT
        REFERENCES sharing_sessions(session_id),
    event_type VARCHAR(80) NOT NULL,
    event_details VARCHAR(500) NOT NULL,
    recorded_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP
);

-- ---------------------------------------------------------------------------
-- 4. PERFORMANCE INDEXES
-- ---------------------------------------------------------------------------

CREATE INDEX idx_sessions_repository_status
    ON sharing_sessions(repository_id, status);

CREATE INDEX idx_shares_session
    ON secret_shares(session_id);

CREATE INDEX idx_participants_active_role
    ON participants(role, participant_id)
    WHERE active = TRUE;

CREATE INDEX idx_recovery_status
    ON recovery_requests(status, requested_at);

CREATE INDEX idx_audit_session_time
    ON recovery_audit(session_id, recorded_at DESC);

-- ---------------------------------------------------------------------------
-- 5. INTEGRITY TRIGGERS
-- ---------------------------------------------------------------------------

CREATE OR REPLACE FUNCTION validate_session_participant()
RETURNS TRIGGER
LANGUAGE plpgsql
AS $$
DECLARE
    session_record sharing_sessions%ROWTYPE;
    participant_record participants%ROWTYPE;
    existing_count INTEGER;
BEGIN
    SELECT *
    INTO session_record
    FROM sharing_sessions
    WHERE session_id = NEW.session_id
    FOR UPDATE;

    IF NOT FOUND THEN
        RAISE EXCEPTION 'Sharing session does not exist';
    END IF;

    IF session_record.status <> 'CREATED' THEN
        RAISE EXCEPTION
            'Participants can only be assigned to CREATED sessions';
    END IF;

    SELECT *
    INTO participant_record
    FROM participants
    WHERE participant_id = NEW.participant_id;

    IF NOT FOUND OR NOT participant_record.active THEN
        RAISE EXCEPTION 'Participant is inactive or unavailable';
    END IF;

    IF participant_record.role NOT IN (
        'CUSTODIAN',
        'SECURITY_OFFICER'
    ) THEN
        RAISE EXCEPTION 'Participant role is not eligible';
    END IF;

    SELECT COUNT(*)
    INTO existing_count
    FROM session_participants
    WHERE session_id = NEW.session_id;

    IF existing_count >= session_record.participant_count THEN
        RAISE EXCEPTION 'Participant capacity exceeded';
    END IF;

    RETURN NEW;
END;
$$;

CREATE TRIGGER trg_validate_session_participant
BEFORE INSERT ON session_participants
FOR EACH ROW
EXECUTE FUNCTION validate_session_participant();


CREATE OR REPLACE FUNCTION validate_secret_share()
RETURNS TRIGGER
LANGUAGE plpgsql
AS $$
DECLARE
    session_record sharing_sessions%ROWTYPE;
BEGIN
    SELECT *
    INTO session_record
    FROM sharing_sessions
    WHERE session_id = NEW.session_id
    FOR UPDATE;

    IF session_record.status <> 'CREATED' THEN
        RAISE EXCEPTION
            'Shares can only be inserted into CREATED sessions';
    END IF;

    IF NEW.x_coordinate <> (
        SELECT assigned_x
        FROM session_participants
        WHERE session_id = NEW.session_id
          AND participant_id = NEW.participant_id
    ) THEN
        RAISE EXCEPTION
            'Share coordinate does not match participant assignment';
    END IF;

    RETURN NEW;
END;
$$;

CREATE TRIGGER trg_validate_secret_share
BEFORE INSERT ON secret_shares
FOR EACH ROW
EXECUTE FUNCTION validate_secret_share();


CREATE OR REPLACE FUNCTION validate_session_distribution()
RETURNS TRIGGER
LANGUAGE plpgsql
AS $$
DECLARE
    participant_total INTEGER;
    share_total INTEGER;
BEGIN
    IF OLD.status = NEW.status THEN
        RETURN NEW;
    END IF;

    IF OLD.status = 'CREATED' AND NEW.status = 'DISTRIBUTED' THEN

        SELECT COUNT(*)
        INTO participant_total
        FROM session_participants
        WHERE session_id = NEW.session_id;

        SELECT COUNT(*)
        INTO share_total
        FROM secret_shares
        WHERE session_id = NEW.session_id;

        IF participant_total <> NEW.participant_count THEN
            RAISE EXCEPTION 'Participant assignment is incomplete';
        END IF;

        IF share_total <> NEW.participant_count THEN
            RAISE EXCEPTION 'Share distribution is incomplete';
        END IF;

    ELSIF OLD.status = 'DISTRIBUTED'
          AND NEW.status NOT IN (
              'RECOVERY_REQUESTED',
              'REVOKED',
              'FAILED'
          ) THEN

        RAISE EXCEPTION 'Invalid session state transition';

    ELSIF OLD.status = 'RECOVERY_REQUESTED'
          AND NEW.status NOT IN (
              'RECOVERED',
              'FAILED',
              'REVOKED'
          ) THEN

        RAISE EXCEPTION 'Invalid recovery transition';

    ELSIF OLD.status IN ('RECOVERED', 'FAILED', 'REVOKED') THEN

        RAISE EXCEPTION 'Terminal session state cannot be changed';

    END IF;

    RETURN NEW;
END;
$$;

CREATE TRIGGER trg_validate_session_distribution
BEFORE UPDATE OF status ON sharing_sessions
FOR EACH ROW
EXECUTE FUNCTION validate_session_distribution();


-- ---------------------------------------------------------------------------
-- 6. POLYNOMIAL EVALUATION
-- ---------------------------------------------------------------------------

CREATE OR REPLACE FUNCTION evaluate_polynomial(
    coefficients NUMERIC[],
    x_value NUMERIC
)
RETURNS NUMERIC
LANGUAGE plpgsql
IMMUTABLE
STRICT
AS $$
DECLARE
    result NUMERIC := 0;
    i INTEGER;
BEGIN
    IF cardinality(coefficients) < 2 THEN
        RAISE EXCEPTION 'Polynomial requires at least two coefficients';
    END IF;

    IF x_value < 1 OR x_value >= 2147483647 THEN
        RAISE EXCEPTION 'Invalid polynomial coordinate';
    END IF;

    -- Coefficients are supplied from constant term upward.
    FOR i IN REVERSE cardinality(coefficients)..1 LOOP
        result := field_add(
            field_multiply(result, x_value),
            coefficients[i]
        );
    END LOOP;

    RETURN result;
END;
$$;


-- ---------------------------------------------------------------------------
-- 7. LAGRANGE RECONSTRUCTION
-- ---------------------------------------------------------------------------

CREATE OR REPLACE FUNCTION reconstruct_secret(
    target_session_id BIGINT
)
RETURNS NUMERIC
LANGUAGE plpgsql
AS $$
DECLARE
    session_record sharing_sessions%ROWTYPE;
    share_record RECORD;
    other_record RECORD;
    submitted_count INTEGER;
    reconstructed NUMERIC := 0;
    numerator NUMERIC;
    denominator NUMERIC;
    basis NUMERIC;
BEGIN
    SELECT *
    INTO session_record
    FROM sharing_sessions
    WHERE session_id = target_session_id;

    IF NOT FOUND THEN
        RAISE EXCEPTION 'Unknown sharing session';
    END IF;

    IF session_record.status NOT IN (
        'DISTRIBUTED',
        'RECOVERY_REQUESTED'
    ) THEN
        RAISE EXCEPTION 'Session is not available for recovery';
    END IF;

    SELECT COUNT(*)
    INTO submitted_count
    FROM recovery_submissions
    WHERE session_id = target_session_id
      AND recovery_id IN (
          SELECT recovery_id
          FROM recovery_requests
          WHERE session_id = target_session_id
            AND status = 'AUTHORIZED'
      );

    IF submitted_count < session_record.threshold THEN
        RAISE EXCEPTION
            'Insufficient authorized shares: required %, received %',
            session_record.threshold,
            submitted_count;
    END IF;

    FOR share_record IN
        SELECT
            s.x_coordinate,
            s.y_coordinate
        FROM recovery_submissions rs
        JOIN recovery_requests rr
          ON rr.recovery_id = rs.recovery_id
        JOIN secret_shares s
          ON s.session_id = rs.session_id
         AND s.participant_id = rs.participant_id
        WHERE rs.session_id = target_session_id
          AND rr.status = 'AUTHORIZED'
        ORDER BY s.x_coordinate
    LOOP

        numerator := 1;
        denominator := 1;

        FOR other_record IN
            SELECT
                s.x_coordinate
            FROM recovery_submissions rs
            JOIN recovery_requests rr
              ON rr.recovery_id = rs.recovery_id
            JOIN secret_shares s
              ON s.session_id = rs.session_id
             AND s.participant_id = rs.participant_id
            WHERE rs.session_id = target_session_id
              AND rr.status = 'AUTHORIZED'
        LOOP

            IF other_record.x_coordinate =
                share_record.x_coordinate THEN
                CONTINUE;
            END IF;

            numerator := field_multiply(
                numerator,
                field_normalize(-other_record.x_coordinate)
            );

            denominator := field_multiply(
                denominator,
                field_subtract(
                    share_record.x_coordinate,
                    other_record.x_coordinate
                )
            );

        END LOOP;

        basis := field_multiply(
            numerator,
            field_inverse(denominator)
        );

        reconstructed := field_add(
            reconstructed,
            field_multiply(
                share_record.y_coordinate,
                basis
            )
        );

    END LOOP;

    RETURN reconstructed;
END;
$$;


-- ---------------------------------------------------------------------------
-- 8. RECOVERY ELIGIBILITY VIEW
-- ---------------------------------------------------------------------------

CREATE OR REPLACE VIEW recovery_eligibility AS
SELECT
    ss.session_id,
    ss.session_name,
    ss.threshold,
    ss.participant_count,
    ss.status,
    COUNT(DISTINCT sp.participant_id) AS assigned_participants,
    COUNT(DISTINCT sh.share_id) AS generated_shares,
    CASE
        WHEN ss.status <> 'DISTRIBUTED' THEN FALSE
        WHEN COUNT(DISTINCT sp.participant_id)
             <> ss.participant_count THEN FALSE
        WHEN COUNT(DISTINCT sh.share_id)
             <> ss.participant_count THEN FALSE
        ELSE TRUE
    END AS distribution_valid
FROM sharing_sessions ss
LEFT JOIN session_participants sp
    ON sp.session_id = ss.session_id
LEFT JOIN secret_shares sh
    ON sh.session_id = ss.session_id
GROUP BY
    ss.session_id,
    ss.session_name,
    ss.threshold,
    ss.participant_count,
    ss.status;


-- ---------------------------------------------------------------------------
-- 9. RECOVERY WORKFLOW PROCEDURE
-- ---------------------------------------------------------------------------

CREATE OR REPLACE PROCEDURE authorize_recovery(
    target_recovery_id BIGINT
)
LANGUAGE plpgsql
AS $$
DECLARE
    request_record recovery_requests%ROWTYPE;
    session_record sharing_sessions%ROWTYPE;
    approval_count INTEGER;
    approval_denials INTEGER;
    submission_count INTEGER;
    invalid_participants INTEGER;
BEGIN
    SELECT *
    INTO request_record
    FROM recovery_requests
    WHERE recovery_id = target_recovery_id
    FOR UPDATE;

    IF NOT FOUND THEN
        RAISE EXCEPTION 'Recovery request does not exist';
    END IF;

    IF request_record.status <> 'PENDING' THEN
        RAISE EXCEPTION 'Recovery request is not pending';
    END IF;

    SELECT *
    INTO session_record
    FROM sharing_sessions
    WHERE session_id = request_record.session_id
    FOR UPDATE;

    IF session_record.status <> 'DISTRIBUTED' THEN
        RAISE EXCEPTION 'Session cannot be recovered';
    END IF;

    IF request_record.required_shares <> session_record.threshold THEN
        RAISE EXCEPTION 'Recovery threshold does not match session policy';
    END IF;

    SELECT
        COUNT(*) FILTER (WHERE approved = TRUE),
        COUNT(*) FILTER (WHERE approved = FALSE)
    INTO approval_count, approval_denials
    FROM recovery_approvals
    WHERE recovery_id = target_recovery_id;

    IF approval_denials > 0 THEN
        UPDATE recovery_requests
        SET status = 'REJECTED'
        WHERE recovery_id = target_recovery_id;

        RAISE EXCEPTION 'Recovery rejected by an approver';
    END IF;

    IF approval_count < session_record.threshold THEN
        RAISE EXCEPTION 'Insufficient recovery approvals';
    END IF;

    SELECT COUNT(*)
    INTO invalid_participants
    FROM recovery_approvals ra
    JOIN participants p
      ON p.participant_id = ra.participant_id
    WHERE ra.recovery_id = target_recovery_id
      AND ra.approved = TRUE
      AND (
          p.active = FALSE
          OR p.role NOT IN ('CUSTODIAN', 'SECURITY_OFFICER')
      );

    IF invalid_participants > 0 THEN
        RAISE EXCEPTION 'Ineligible recovery approver detected';
    END IF;

    SELECT COUNT(*)
    INTO submission_count
    FROM recovery_submissions
    WHERE recovery_id = target_recovery_id;

    IF submission_count < session_record.threshold THEN
        RAISE EXCEPTION 'Insufficient submitted shares';
    END IF;

    -- Every submitted share must have an affirmative approval.
    IF EXISTS (
        SELECT 1
        FROM recovery_submissions rs
        LEFT JOIN recovery_approvals ra
          ON ra.recovery_id = rs.recovery_id
         AND ra.participant_id = rs.participant_id
        WHERE rs.recovery_id = target_recovery_id
          AND (
              ra.participant_id IS NULL
              OR ra.approved = FALSE
          )
    ) THEN
        RAISE EXCEPTION 'Submitted share lacks authorization';
    END IF;

    UPDATE recovery_requests
    SET status = 'AUTHORIZED',
        submitted_shares = submission_count
    WHERE recovery_id = target_recovery_id;

    UPDATE sharing_sessions
    SET status = 'RECOVERY_REQUESTED'
    WHERE session_id = request_record.session_id;

    INSERT INTO recovery_audit (
        recovery_id,
        session_id,
        event_type,
        event_details
    )
    VALUES (
        target_recovery_id,
        request_record.session_id,
        'RECOVERY_AUTHORIZED',
        'Threshold authorization and share submission validated'
    );
END;
$$;


-- ---------------------------------------------------------------------------
-- 10. DEMONSTRATION REPOSITORIES AND PARTICIPANTS
-- ---------------------------------------------------------------------------

INSERT INTO repositories (
    repository_name,
    owner_name
)
VALUES
    ('SECURE-PLATFORM', 'Security Engineering'),
    ('INFRASTRUCTURE-CORE', 'Infrastructure Team');

INSERT INTO participants (
    participant_name,
    role,
    organization_unit
)
VALUES
    ('Custodian Alpha', 'CUSTODIAN', 'Security'),
    ('Custodian Beta', 'CUSTODIAN', 'Security'),
    ('Security Officer Gamma', 'SECURITY_OFFICER', 'Security'),
    ('Custodian Delta', 'CUSTODIAN', 'Infrastructure'),
    ('Security Officer Epsilon', 'SECURITY_OFFICER', 'Infrastructure'),
    ('Platform Administrator', 'ADMINISTRATOR', 'IT'),
    ('Independent Auditor', 'AUDITOR', 'Audit');


-- ---------------------------------------------------------------------------
-- 11. CREATE A 3-OF-5 SECRET SHARING SESSION
-- ---------------------------------------------------------------------------

INSERT INTO sharing_sessions (
    repository_id,
    session_name,
    secret_description,
    threshold,
    participant_count,
    created_by
)
SELECT
    r.repository_id,
    'MASTER-KEY-DEMO',
    'Demonstration repository recovery secret',
    3,
    5,
    p.participant_id
FROM repositories r
CROSS JOIN participants p
WHERE r.repository_name = 'SECURE-PLATFORM'
  AND p.participant_name = 'Custodian Alpha';


-- Obtain session and participant assignments.
INSERT INTO session_participants (
    session_id,
    participant_id,
    assigned_x
)
SELECT
    ss.session_id,
    p.participant_id,
    assignments.x
FROM sharing_sessions ss
CROSS JOIN (
    VALUES
        ('Custodian Alpha', 1::NUMERIC),
        ('Custodian Beta', 2::NUMERIC),
        ('Security Officer Gamma', 3::NUMERIC),
        ('Custodian Delta', 4::NUMERIC),
        ('Security Officer Epsilon', 5::NUMERIC)
) AS assignments(name, x)
JOIN participants p
  ON p.participant_name = assignments.name
WHERE ss.session_name = 'MASTER-KEY-DEMO';


-- ---------------------------------------------------------------------------
-- 12. GENERATE DEMONSTRATION SHARES
-- ---------------------------------------------------------------------------

/*
    Demonstration polynomial:

        f(x) = 123456789 + 12345x + 6789x^2 mod p

    Secret:
        f(0) = 123456789

    Threshold:
        3

    The coefficients are fixed only to make the database example
    reproducible. Production coefficients must be random and secret.
*/

INSERT INTO secret_shares (
    session_id,
    participant_id,
    x_coordinate,
    y_coordinate
)
SELECT
    sp.session_id,
    sp.participant_id,
    sp.assigned_x,
    evaluate_polynomial(
        ARRAY[
            123456789::NUMERIC,
            12345::NUMERIC,
            6789::NUMERIC
        ],
        sp.assigned_x
    )
FROM session_participants sp
JOIN sharing_sessions ss
    ON ss.session_id = sp.session_id
WHERE ss.session_name = 'MASTER-KEY-DEMO';


-- Mark the distribution complete.
UPDATE sharing_sessions
SET status = 'DISTRIBUTED'
WHERE session_name = 'MASTER-KEY-DEMO';


-- ---------------------------------------------------------------------------
-- 13. CREATE A RECOVERY REQUEST
-- ---------------------------------------------------------------------------

INSERT INTO recovery_requests (
    session_id,
    requested_by,
    required_shares
)
SELECT
    ss.session_id,
    p.participant_id,
    ss.threshold
FROM sharing_sessions ss
JOIN participants p
    ON p.participant_name = 'Custodian Alpha'
WHERE ss.session_name = 'MASTER-KEY-DEMO';


-- Three eligible custodians approve.
INSERT INTO recovery_approvals (
    recovery_id,
    participant_id,
    approved,
    decision_reason
)
SELECT
    rr.recovery_id,
    p.participant_id,
    TRUE,
    'Authorized threshold recovery approval'
FROM recovery_requests rr
CROSS JOIN participants p
WHERE rr.session_id = (
    SELECT session_id
    FROM sharing_sessions
    WHERE session_name = 'MASTER-KEY-DEMO'
)
AND p.participant_name IN (
    'Custodian Alpha',
    'Custodian Beta',
    'Security Officer Gamma'
);


-- Three participants submit their assigned shares.
INSERT INTO recovery_submissions (
    recovery_id,
    participant_id,
    session_id
)
SELECT
    rr.recovery_id,
    sp.participant_id,
    sp.session_id
FROM recovery_requests rr
JOIN session_participants sp
    ON sp.session_id = rr.session_id
JOIN participants p
    ON p.participant_id = sp.participant_id
WHERE p.participant_name IN (
    'Custodian Alpha',
    'Custodian Beta',
    'Security Officer Gamma'
);


-- ---------------------------------------------------------------------------
-- 14. TRANSACTIONAL RECOVERY
-- ---------------------------------------------------------------------------

/*
    Recovery authorization and interpolation are kept inside
    one transaction.

    The reconstructed value is displayed for this demonstration.
    Production systems should not persist plaintext secrets or
    expose them in general-purpose database logs.
*/

DO $$
DECLARE
    target_recovery_id BIGINT;
    recovered_secret NUMERIC;
BEGIN
    SELECT recovery_id
    INTO target_recovery_id
    FROM recovery_requests
    WHERE session_id = (
        SELECT session_id
        FROM sharing_sessions
        WHERE session_name = 'MASTER-KEY-DEMO'
    );

    CALL authorize_recovery(target_recovery_id);

    recovered_secret := reconstruct_secret(
        (
            SELECT session_id
            FROM recovery_requests
            WHERE recovery_id = target_recovery_id
        )
    );

    IF recovered_secret <> 123456789 THEN
        RAISE EXCEPTION 'Secret verification failed';
    END IF;

    UPDATE recovery_requests
    SET status = 'COMPLETED',
        completed_at = CURRENT_TIMESTAMP
    WHERE recovery_id = target_recovery_id;

    UPDATE sharing_sessions
    SET status = 'RECOVERED'
    WHERE session_id = (
        SELECT session_id
        FROM recovery_requests
        WHERE recovery_id = target_recovery_id
    );

    INSERT INTO recovery_audit (
        recovery_id,
        session_id,
        event_type,
        event_details
    )
    SELECT
        target_recovery_id,
        session_id,
        'RECOVERY_COMPLETED',
        'Secret reconstructed and verification passed'
    FROM recovery_requests
    WHERE recovery_id = target_recovery_id;

    RAISE NOTICE 'Recovery verified successfully';
    RAISE NOTICE 'Recovered secret: %', recovered_secret;
END;
$$;

COMMIT;


-- ---------------------------------------------------------------------------
-- 15. RETRIEVAL QUERIES
-- ---------------------------------------------------------------------------

-- Repository secret-sharing sessions.
SELECT
    r.repository_name,
    ss.session_name,
    ss.threshold,
    ss.participant_count,
    ss.status,
    ss.created_at
FROM sharing_sessions ss
JOIN repositories r
    ON r.repository_id = ss.repository_id
ORDER BY ss.created_at DESC;


-- Participant assignments and share availability.
SELECT
    ss.session_name,
    p.participant_name,
    p.role,
    sp.assigned_x,
    sh.y_coordinate,
    p.active
FROM session_participants sp
JOIN sharing_sessions ss
    ON ss.session_id = sp.session_id
JOIN participants p
    ON p.participant_id = sp.participant_id
LEFT JOIN secret_shares sh
    ON sh.session_id = sp.session_id
   AND sh.participant_id = sp.participant_id
ORDER BY ss.session_name, sp.assigned_x;


-- ---------------------------------------------------------------------------
-- 16. VALIDATION QUERIES
-- ---------------------------------------------------------------------------

-- Detect missing shares.
SELECT
    ss.session_name,
    ss.participant_count,
    COUNT(sh.share_id) AS actual_shares,
    ss.participant_count - COUNT(sh.share_id) AS missing_shares
FROM sharing_sessions ss
LEFT JOIN secret_shares sh
    ON sh.session_id = ss.session_id
GROUP BY
    ss.session_id,
    ss.session_name,
    ss.participant_count;


-- Detect ineligible or inactive custodians.
SELECT
    p.participant_name,
    p.role,
    p.active
FROM participants p
WHERE p.role NOT IN ('CUSTODIAN', 'SECURITY_OFFICER')
   OR p.active = FALSE;


-- ---------------------------------------------------------------------------
-- 17. AGGREGATION AND REPORTING
-- ---------------------------------------------------------------------------

-- Session distribution report.
SELECT
    status,
    COUNT(*) AS session_count,
    AVG(threshold) AS average_threshold,
    AVG(participant_count) AS average_participants
FROM sharing_sessions
GROUP BY status
ORDER BY status;


-- Recovery processing report.
SELECT
    rr.recovery_id,
    ss.session_name,
    rr.status,
    rr.required_shares,
    rr.submitted_shares,
    COUNT(DISTINCT ra.participant_id)
        FILTER (WHERE ra.approved) AS approval_count,
    rr.requested_at,
    rr.completed_at
FROM recovery_requests rr
JOIN sharing_sessions ss
    ON ss.session_id = rr.session_id
LEFT JOIN recovery_approvals ra
    ON ra.recovery_id = rr.recovery_id
GROUP BY
    rr.recovery_id,
    ss.session_name,
    rr.status,
    rr.required_shares,
    rr.submitted_shares,
    rr.requested_at,
    rr.completed_at
ORDER BY rr.requested_at DESC;


-- ---------------------------------------------------------------------------
-- 18. CTE-BASED ELIGIBILITY EVALUATION
-- ---------------------------------------------------------------------------

WITH session_metrics AS (
    SELECT
        ss.session_id,
        ss.session_name,
        ss.threshold,
        ss.participant_count,
        COUNT(DISTINCT sp.participant_id) AS participants_assigned,
        COUNT(DISTINCT sh.share_id) AS shares_created
    FROM sharing_sessions ss
    LEFT JOIN session_participants sp
        ON sp.session_id = ss.session_id
    LEFT JOIN secret_shares sh
        ON sh.session_id = ss.session_id
    GROUP BY
        ss.session_id,
        ss.session_name,
        ss.threshold,
        ss.participant_count
),
eligibility AS (
    SELECT
        *,
        CASE
            WHEN participants_assigned <> participant_count
                THEN 'INCOMPLETE_PARTICIPANTS'
            WHEN shares_created <> participant_count
                THEN 'INCOMPLETE_SHARES'
            WHEN shares_created < threshold
                THEN 'BELOW_THRESHOLD'
            ELSE 'DISTRIBUTION_READY'
        END AS eligibility_result
    FROM session_metrics
)
SELECT *
FROM eligibility
ORDER BY session_id;


-- ---------------------------------------------------------------------------
-- 19. RECOVERY AUDIT REPORT
-- ---------------------------------------------------------------------------

SELECT
    ra.audit_id,
    ss.session_name,
    rr.recovery_id,
    ra.event_type,
    ra.event_details,
    ra.recorded_at
FROM recovery_audit ra
LEFT JOIN sharing_sessions ss
    ON ss.session_id = ra.session_id
LEFT JOIN recovery_requests rr
    ON rr.recovery_id = ra.recovery_id
ORDER BY ra.recorded_at DESC;


-- ---------------------------------------------------------------------------
-- 20. FIELD ARITHMETIC VERIFICATION
-- ---------------------------------------------------------------------------

SELECT
    field_normalize(2147483648) AS normalized_value,
    field_add(2147483640, 20) AS modular_sum,
    field_multiply(100000, 200000) AS modular_product,
    field_inverse(5) AS inverse_of_five,
    field_multiply(
        5,
        field_inverse(5)
    ) AS inverse_verification;


-- ---------------------------------------------------------------------------
-- 21. SESSION ELIGIBILITY VIEW
-- ---------------------------------------------------------------------------

SELECT *
FROM recovery_eligibility
ORDER BY session_id;

/*
===============================================================================
PRODUCTION SECURITY CONSIDERATIONS
===============================================================================

1. Never generate polynomial coefficients using PostgreSQL random().
2. Generate coefficients using a cryptographically secure random source.
3. Use authenticated encryption for share storage.
4. Separate database administrators from secret custodians.
5. Apply least-privilege database roles.
6. Prevent unauthorized direct access to secret_shares.
7. Use row-level security where appropriate.
8. Record recovery authorization and administrative activity.
9. Protect audit records against modification.
10. Use independent backups and key-rotation procedures.
11. Add verifiable secret-sharing mechanisms if malicious share
    substitution must be detected cryptographically.
12. Standard Shamir sharing does not provide authenticated encryption,
    participant identity verification, or protection against malicious
    participants by itself.
13. The sample recovery function is a controlled demonstration.
    It must not be exposed as a general-purpose secret-reading endpoint.
14. The schema does not provide a complete production key-management
    system. Access-control policies, encrypted storage, secure transport,
    and operational key custody remain essential.
===============================================================================
*/
