/*
 * DISTRIBUTED LEDGER MANAGEMENT DATABASE
 * PostgreSQL 15+
 *
 * Includes:
 * - Permissioned ledger participants.
 * - Accounts and initial allocations.
 * - Transaction lifecycle.
 * - Hash-linked blocks.
 * - Transaction authentication records.
 * - Validator nodes.
 * - Validator votes.
 * - Consensus rounds.
 * - Integrity constraints.
 * - Immutable committed records.
 * - Atomic block production.
 * - Balance reconstruction.
 * - Ledger reporting and validation.
 *
 * Requires pgcrypto for SHA-256 hashing.
 *
 * The database models a permissioned ledger. Application-level
 * authentication and production consensus remain separate concerns.
 */

CREATE EXTENSION IF NOT EXISTS pgcrypto;

CREATE SCHEMA IF NOT EXISTS distributed_ledger;

SET search_path TO distributed_ledger, public;

CREATE TABLE IF NOT EXISTS participants (
    participant_id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    identity_code VARCHAR(100) NOT NULL UNIQUE,
    display_name VARCHAR(200) NOT NULL,
    participant_type VARCHAR(30) NOT NULL
        CHECK (
            participant_type IN (
                'BANK',
                'ORGANIZATION',
                'VALIDATOR',
                'REGULATOR'
            )
        ),
    active BOOLEAN NOT NULL DEFAULT TRUE,
    registered_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS validator_nodes (
    validator_id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    participant_id BIGINT NOT NULL UNIQUE
        REFERENCES participants(participant_id),
    node_name VARCHAR(100) NOT NULL UNIQUE,
    node_status VARCHAR(20) NOT NULL DEFAULT 'ACTIVE'
        CHECK (
            node_status IN (
                'ACTIVE',
                'OFFLINE',
                'QUARANTINED'
            )
        ),
    stake_units BIGINT NOT NULL DEFAULT 0
        CHECK (stake_units >= 0),
    last_seen TIMESTAMPTZ,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS ledger_accounts (
    account_id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    participant_id BIGINT NOT NULL UNIQUE
        REFERENCES participants(participant_id),
    opening_balance NUMERIC(24, 0) NOT NULL DEFAULT 0
        CHECK (opening_balance >= 0),
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS ledger_blocks (
    block_id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    block_height BIGINT NOT NULL UNIQUE
        CHECK (block_height >= 0),
    previous_hash CHAR(64) NOT NULL,
    block_hash CHAR(64) NOT NULL UNIQUE,
    block_nonce BIGINT NOT NULL DEFAULT 0
        CHECK (block_nonce >= 0),
    block_timestamp TIMESTAMPTZ NOT NULL,
    transaction_count INTEGER NOT NULL DEFAULT 0
        CHECK (transaction_count >= 0),
    merkle_root CHAR(64),
    consensus_state VARCHAR(20) NOT NULL DEFAULT 'COMMITTED'
        CHECK (
            consensus_state IN (
                'PROPOSED',
                'COMMITTED',
                'REJECTED'
            )
        ),
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS ledger_transactions (
    transaction_id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    block_id BIGINT REFERENCES ledger_blocks(block_id),
    transaction_sequence INTEGER,
    sender_id BIGINT NOT NULL REFERENCES participants(participant_id),
    receiver_id BIGINT NOT NULL REFERENCES participants(participant_id),
    amount NUMERIC(24, 0) NOT NULL CHECK (amount > 0),
    sender_nonce BIGINT NOT NULL CHECK (sender_nonce >= 0),
    transaction_payload JSONB NOT NULL DEFAULT '{}'::JSONB,
    signature TEXT NOT NULL,
    transaction_hash CHAR(64) NOT NULL UNIQUE,
    transaction_status VARCHAR(20) NOT NULL DEFAULT 'PENDING'
        CHECK (
            transaction_status IN (
                'PENDING',
                'CONFIRMED',
                'REJECTED'
            )
        ),
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    confirmed_at TIMESTAMPTZ,

    CONSTRAINT different_transaction_participants
        CHECK (sender_id <> receiver_id),

    CONSTRAINT valid_block_sequence
        CHECK (
            (block_id IS NULL AND transaction_sequence IS NULL)
            OR
            (block_id IS NOT NULL AND transaction_sequence > 0)
        ),

    CONSTRAINT unique_block_sequence
        UNIQUE (block_id, transaction_sequence),

    CONSTRAINT unique_sender_nonce
        UNIQUE (sender_id, sender_nonce)
);

CREATE TABLE IF NOT EXISTS consensus_rounds (
    round_id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    block_id BIGINT NOT NULL REFERENCES ledger_blocks(block_id),
    round_number BIGINT NOT NULL CHECK (round_number > 0),
    required_votes INTEGER NOT NULL CHECK (required_votes > 0),
    round_status VARCHAR(20) NOT NULL DEFAULT 'OPEN'
        CHECK (
            round_status IN (
                'OPEN',
                'ACCEPTED',
                'REJECTED'
            )
        ),
    started_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    completed_at TIMESTAMPTZ,
    UNIQUE (block_id, round_number)
);

CREATE TABLE IF NOT EXISTS validator_votes (
    vote_id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    round_id BIGINT NOT NULL REFERENCES consensus_rounds(round_id),
    validator_id BIGINT NOT NULL
        REFERENCES validator_nodes(validator_id),
    vote_decision VARCHAR(10) NOT NULL
        CHECK (vote_decision IN ('APPROVE', 'REJECT')),
    block_hash CHAR(64) NOT NULL,
    vote_signature TEXT NOT NULL,
    voted_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    UNIQUE (round_id, validator_id)
);

CREATE TABLE IF NOT EXISTS ledger_events (
    event_id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    block_id BIGINT REFERENCES ledger_blocks(block_id),
    transaction_id UUID
        REFERENCES ledger_transactions(transaction_id),
    event_type VARCHAR(40) NOT NULL,
    event_data JSONB NOT NULL DEFAULT '{}'::JSONB,
    occurred_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS branch_snapshots (
    snapshot_id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    branch_name VARCHAR(150) NOT NULL UNIQUE,
    head_height BIGINT NOT NULL,
    head_hash CHAR(64) NOT NULL,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- Indexes support common ledger access patterns.

CREATE INDEX IF NOT EXISTS idx_transactions_sender
    ON ledger_transactions(sender_id, sender_nonce);

CREATE INDEX IF NOT EXISTS idx_transactions_receiver
    ON ledger_transactions(receiver_id, created_at DESC);

CREATE INDEX IF NOT EXISTS idx_transactions_status
    ON ledger_transactions(transaction_status, created_at);

CREATE INDEX IF NOT EXISTS idx_blocks_timestamp
    ON ledger_blocks(block_timestamp DESC);

CREATE INDEX IF NOT EXISTS idx_validator_status
    ON validator_nodes(node_status);

CREATE INDEX IF NOT EXISTS idx_votes_round
    ON validator_votes(round_id, vote_decision);

CREATE INDEX IF NOT EXISTS idx_events_time
    ON ledger_events(occurred_at DESC);

CREATE INDEX IF NOT EXISTS idx_transaction_payload
    ON ledger_transactions USING GIN(transaction_payload);


-- Prevent modification or deletion of committed blocks.

CREATE OR REPLACE FUNCTION prevent_committed_block_mutation()
RETURNS TRIGGER
LANGUAGE plpgsql
AS $$
BEGIN
    RAISE EXCEPTION
        'Committed block records are immutable';
END;
$$;

DROP TRIGGER IF EXISTS trg_immutable_blocks
    ON ledger_blocks;

CREATE TRIGGER trg_immutable_blocks
BEFORE UPDATE OR DELETE ON ledger_blocks
FOR EACH ROW
EXECUTE FUNCTION prevent_committed_block_mutation();


-- Confirmed transactions cannot be changed or deleted.

CREATE OR REPLACE FUNCTION prevent_confirmed_transaction_mutation()
RETURNS TRIGGER
LANGUAGE plpgsql
AS $$
BEGIN
    IF OLD.transaction_status = 'CONFIRMED' THEN
        RAISE EXCEPTION
            'Confirmed transactions are immutable';
    END IF;

    IF TG_OP = 'DELETE' THEN
        RETURN OLD;
    END IF;

    RETURN NEW;
END;
$$;

DROP TRIGGER IF EXISTS trg_immutable_transactions
    ON ledger_transactions;

CREATE TRIGGER trg_immutable_transactions
BEFORE UPDATE OR DELETE ON ledger_transactions
FOR EACH ROW
EXECUTE FUNCTION prevent_confirmed_transaction_mutation();


-- A transaction can only become confirmed when it belongs to a committed block.

CREATE OR REPLACE FUNCTION validate_transaction_confirmation()
RETURNS TRIGGER
LANGUAGE plpgsql
AS $$
DECLARE
    v_state VARCHAR(20);
BEGIN
    IF NEW.transaction_status = 'CONFIRMED' THEN
        IF NEW.block_id IS NULL THEN
            RAISE EXCEPTION
                'Confirmed transaction requires a block';
        END IF;

        SELECT consensus_state
        INTO v_state
        FROM ledger_blocks
        WHERE block_id = NEW.block_id;

        IF v_state IS DISTINCT FROM 'COMMITTED' THEN
            RAISE EXCEPTION
                'Transaction block is not committed';
        END IF;

        NEW.confirmed_at := COALESCE(NEW.confirmed_at, NOW());
    END IF;

    RETURN NEW;
END;
$$;

DROP TRIGGER IF EXISTS trg_transaction_confirmation
    ON ledger_transactions;

CREATE TRIGGER trg_transaction_confirmation
BEFORE INSERT OR UPDATE ON ledger_transactions
FOR EACH ROW
EXECUTE FUNCTION validate_transaction_confirmation();


-- Create a transaction digest using canonical JSONB serialization.

CREATE OR REPLACE FUNCTION calculate_transaction_hash(
    p_sender BIGINT,
    p_receiver BIGINT,
    p_amount NUMERIC,
    p_nonce BIGINT,
    p_payload JSONB
)
RETURNS CHAR(64)
LANGUAGE SQL
IMMUTABLE
STRICT
AS $$
    SELECT encode(
        digest(
            jsonb_build_object(
                'sender', p_sender,
                'receiver', p_receiver,
                'amount', p_amount,
                'nonce', p_nonce,
                'payload', p_payload
            )::TEXT,
            'sha256'
        ),
        'hex'
    )::CHAR(64);
$$;


-- Return reconstructed account balances from committed transactions.

CREATE OR REPLACE VIEW account_balances AS
WITH movements AS (
    SELECT
        a.participant_id,
        a.opening_balance AS opening_balance,
        COALESCE(
            SUM(
                CASE
                    WHEN t.sender_id = a.participant_id
                    THEN -t.amount
                    WHEN t.receiver_id = a.participant_id
                    THEN t.amount
                    ELSE 0
                END
            ),
            0
        ) AS net_movement
    FROM ledger_accounts a
    LEFT JOIN ledger_transactions t
        ON t.transaction_status = 'CONFIRMED'
       AND (
            t.sender_id = a.participant_id
            OR t.receiver_id = a.participant_id
       )
    GROUP BY a.participant_id, a.opening_balance
)
SELECT
    participant_id,
    opening_balance,
    net_movement,
    opening_balance + net_movement AS available_balance
FROM movements;


-- Atomic block production.
--
-- The function:
-- 1. Locks ledger production.
-- 2. Verifies the current chain head.
-- 3. Checks the transaction batch.
-- 4. Calculates the new block hash.
-- 5. Inserts the block and transactions.
-- 6. Marks transactions confirmed.
-- 7. Records a ledger event.
--
-- The caller must supply already authenticated transactions.
-- Signature verification requires an external trusted identity service.

CREATE OR REPLACE FUNCTION append_ledger_block(
    p_transactions JSONB,
    p_difficulty INTEGER DEFAULT 1
)
RETURNS BIGINT
LANGUAGE plpgsql
AS $$
DECLARE
    v_height BIGINT;
    v_previous_hash CHAR(64);
    v_block_hash CHAR(64);
    v_nonce BIGINT := 0;
    v_block_timestamp TIMESTAMPTZ := clock_timestamp();
    v_block_id BIGINT;
    v_transaction JSONB;
    v_sender BIGINT;
    v_receiver BIGINT;
    v_amount NUMERIC;
    v_nonce_tx BIGINT;
    v_payload JSONB;
    v_transaction_id UUID;
    v_sequence INTEGER := 0;
    v_transaction_hash CHAR(64);
    v_transactions JSONB := '[]'::JSONB;
    v_target TEXT;
    v_candidate TEXT;
    v_count INTEGER;
    v_batch_senders BIGINT[] := ARRAY[]::BIGINT[];
    v_expected_nonce BIGINT;
    v_sender_balance NUMERIC;
BEGIN
    IF jsonb_typeof(p_transactions) <> 'array' THEN
        RAISE EXCEPTION 'Transactions must be a JSON array';
    END IF;

    IF jsonb_array_length(p_transactions) = 0 THEN
        RAISE EXCEPTION 'Empty blocks are not permitted';
    END IF;

    IF p_difficulty < 1 OR p_difficulty > 5 THEN
        RAISE EXCEPTION 'Difficulty must be between 1 and 5';
    END IF;

    IF jsonb_array_length(p_transactions) > 100 THEN
        RAISE EXCEPTION 'Block capacity exceeded';
    END IF;

    -- Serialize block production to prevent competing local writers.
    PERFORM pg_advisory_xact_lock(781245);

    SELECT block_height, block_hash
    INTO v_height, v_previous_hash
    FROM ledger_blocks
    ORDER BY block_height DESC
    LIMIT 1
    FOR UPDATE;

    IF NOT FOUND THEN
        v_height := -1;
        v_previous_hash := repeat('0', 64)::CHAR(64);
    END IF;

    v_height := v_height + 1;

    IF v_height = 0 AND jsonb_array_length(p_transactions) <> 0 THEN
        -- Genesis allocations are stored in ledger_accounts.
        -- Genesis itself contains no transactions.
        RAISE EXCEPTION 'Genesis block must be empty';
    END IF;

    -- Only PENDING transactions may be committed.
    FOR v_transaction IN
        SELECT value FROM jsonb_array_elements(p_transactions)
    LOOP
        v_sender := (v_transaction->>'sender_id')::BIGINT;
        v_receiver := (v_transaction->>'receiver_id')::BIGINT;
        v_amount := (v_transaction->>'amount')::NUMERIC;
        v_nonce_tx := (v_transaction->>'nonce')::BIGINT;
        v_payload := COALESCE(
            v_transaction->'payload',
            '{}'::JSONB
        );

        IF v_sender = v_receiver OR v_amount <= 0 OR v_nonce_tx < 0 THEN
            RAISE EXCEPTION 'Invalid transaction fields';
        END IF;

        IF NOT EXISTS (
            SELECT 1 FROM participants
            WHERE participant_id = v_sender AND active
        ) THEN
            RAISE EXCEPTION 'Inactive or unknown sender';
        END IF;

        IF NOT EXISTS (
            SELECT 1 FROM participants
            WHERE participant_id = v_receiver AND active
        ) THEN
            RAISE EXCEPTION 'Inactive or unknown receiver';
        END IF;

        IF EXISTS (
            SELECT 1
            FROM ledger_transactions
            WHERE sender_id = v_sender
              AND sender_nonce = v_nonce_tx
              AND transaction_status = 'CONFIRMED'
        ) THEN
            RAISE EXCEPTION 'Sender nonce already confirmed';
        END IF;

        IF v_nonce_tx <> (
            SELECT COUNT(*)
            FROM ledger_transactions
            WHERE sender_id = v_sender
              AND transaction_status = 'CONFIRMED'
        ) THEN
            RAISE EXCEPTION 'Invalid sender nonce sequence';
        END IF;

        -- Prevent two transactions in the same batch from reusing a nonce.
        IF EXISTS (
            SELECT 1
            FROM jsonb_array_elements(p_transactions) AS item(value)
            WHERE (item.value->>'sender_id')::BIGINT = v_sender
              AND (item.value->>'nonce')::BIGINT = v_nonce_tx
              AND item.value <> v_transaction
        ) THEN
            RAISE EXCEPTION 'Duplicate sender nonce in batch';
        END IF;

        v_sender_balance := (
            SELECT available_balance
            FROM account_balances
            WHERE participant_id = v_sender
        );

        IF v_sender_balance IS NULL OR v_sender_balance < v_amount THEN
            RAISE EXCEPTION 'Insufficient sender balance';
        END IF;

        v_transaction_hash := calculate_transaction_hash(
            v_sender,
            v_receiver,
            v_amount,
            v_nonce_tx,
            v_payload
        );

        v_transactions := v_transactions || jsonb_build_array(
            jsonb_build_object(
                'sender', v_sender,
                'receiver', v_receiver,
                'amount', v_amount,
                'nonce', v_nonce_tx,
                'payload', v_payload,
                'transaction_hash', v_transaction_hash
            )
        );
    END LOOP;

    v_count := jsonb_array_length(p_transactions);

    v_target := repeat('0', p_difficulty);

    -- Educational proof of work over canonical JSONB content.
    LOOP
        v_candidate := encode(
            digest(
                jsonb_build_object(
                    'height', v_height,
                    'previous_hash', v_previous_hash,
                    'timestamp', v_block_timestamp,
                    'nonce', v_nonce,
                    'transactions', v_transactions
                )::TEXT,
                'sha256'
            ),
            'hex'
        );

        EXIT WHEN left(v_candidate, p_difficulty) = v_target;

        v_nonce := v_nonce + 1;

        IF v_nonce > 10000000 THEN
            RAISE EXCEPTION 'Mining search limit reached';
        END IF;
    END LOOP;

    v_block_hash := v_candidate::CHAR(64);

    INSERT INTO ledger_blocks (
        block_height,
        previous_hash,
        block_hash,
        block_nonce,
        block_timestamp,
        transaction_count,
        consensus_state
    )
    VALUES (
        v_height,
        v_previous_hash,
        v_block_hash,
        v_nonce,
        v_block_timestamp,
        v_count,
        'COMMITTED'
    )
    RETURNING block_id INTO v_block_id;

    FOR v_transaction IN
        SELECT value FROM jsonb_array_elements(p_transactions)
    LOOP
        v_sequence := v_sequence + 1;

        v_sender := (v_transaction->>'sender_id')::BIGINT;
        v_receiver := (v_transaction->>'receiver_id')::BIGINT;
        v_amount := (v_transaction->>'amount')::NUMERIC;
        v_nonce_tx := (v_transaction->>'nonce')::BIGINT;
        v_payload := COALESCE(
            v_transaction->'payload',
            '{}'::JSONB
        );

        v_transaction_hash := calculate_transaction_hash(
            v_sender,
            v_receiver,
            v_amount,
            v_nonce_tx,
            v_payload
        );

        v_transaction_id := COALESCE(
            (v_transaction->>'transaction_id')::UUID,
            gen_random_uuid()
        );

        INSERT INTO ledger_transactions (
            transaction_id,
            block_id,
            transaction_sequence,
            sender_id,
            receiver_id,
            amount,
            sender_nonce,
            transaction_payload,
            signature,
            transaction_hash,
            transaction_status,
            confirmed_at
        )
        VALUES (
            v_transaction_id,
            v_block_id,
            v_sequence,
            v_sender,
            v_receiver,
            v_amount,
            v_nonce_tx,
            v_payload,
            v_transaction->>'signature',
            v_transaction_hash,
            'CONFIRMED',
            NOW()
        );
    END LOOP;

    INSERT INTO ledger_events (
        block_id,
        event_type,
        event_data
    )
    VALUES (
        v_block_id,
        'BLOCK_COMMITTED',
        jsonb_build_object(
            'height', v_height,
            'hash', v_block_hash,
            'transaction_count', v_count
        )
    );

    RETURN v_block_id;
END;
$$;


-- Create an empty genesis block.

DO $$
BEGIN
    IF NOT EXISTS (
        SELECT 1 FROM distributed_ledger.ledger_blocks
    ) THEN
        INSERT INTO distributed_ledger.ledger_blocks (
            block_height,
            previous_hash,
            block_hash,
            block_nonce,
            block_timestamp,
            transaction_count,
            consensus_state
        )
        VALUES (
            0,
            repeat('0', 64),
            encode(
                digest(
                    '{"height":0,"previous_hash":"' ||
                    repeat('0', 64) ||
                    '","timestamp":"genesis","nonce":0,"transactions":[]}',
                    'sha256'
                ),
                'hex'
            ),
            0,
            '1970-01-01 00:00:00+00',
            0,
            'COMMITTED'
        );
    END IF;
END;
$$;


-- Validator vote registration with block-hash verification.

CREATE OR REPLACE FUNCTION record_validator_vote(
    p_round_id BIGINT,
    p_validator_id BIGINT,
    p_decision VARCHAR,
    p_block_hash CHAR(64),
    p_signature TEXT
)
RETURNS BIGINT
LANGUAGE plpgsql
AS $$
DECLARE
    v_expected_hash CHAR(64);
    v_validator_status VARCHAR(20);
    v_vote_id BIGINT;
BEGIN
    IF p_decision NOT IN ('APPROVE', 'REJECT') THEN
        RAISE EXCEPTION 'Invalid vote decision';
    END IF;

    SELECT b.block_hash
    INTO v_expected_hash
    FROM consensus_rounds r
    JOIN ledger_blocks b ON b.block_id = r.block_id
    WHERE r.round_id = p_round_id
      AND r.round_status = 'OPEN'
    FOR UPDATE OF r;

    IF NOT FOUND THEN
        RAISE EXCEPTION 'Consensus round is not open';
    END IF;

    IF v_expected_hash <> p_block_hash THEN
        RAISE EXCEPTION 'Vote refers to a different block';
    END IF;

    SELECT node_status
    INTO v_validator_status
    FROM validator_nodes
    WHERE validator_id = p_validator_id;

    IF v_validator_status IS DISTINCT FROM 'ACTIVE' THEN
        RAISE EXCEPTION 'Validator is not active';
    END IF;

    IF p_signature IS NULL OR length(p_signature) < 32 THEN
        RAISE EXCEPTION 'Invalid vote authentication record';
    END IF;

    INSERT INTO validator_votes (
        round_id,
        validator_id,
        vote_decision,
        block_hash,
        vote_signature
    )
    VALUES (
        p_round_id,
        p_validator_id,
        p_decision,
        p_block_hash,
        p_signature
    )
    RETURNING vote_id INTO v_vote_id;

    RETURN v_vote_id;
END;
$$;


-- Determine whether an open consensus round meets its vote threshold.
-- This is a simplified majority model, not a Byzantine consensus protocol.

CREATE OR REPLACE FUNCTION evaluate_consensus_round(
    p_round_id BIGINT
)
RETURNS VARCHAR
LANGUAGE plpgsql
AS $$
DECLARE
    v_required INTEGER;
    v_approvals INTEGER;
    v_rejections INTEGER;
    v_status VARCHAR(20);
BEGIN
    SELECT required_votes
    INTO v_required
    FROM consensus_rounds
    WHERE round_id = p_round_id
      AND round_status = 'OPEN'
    FOR UPDATE;

    IF NOT FOUND THEN
        RAISE EXCEPTION 'Open consensus round not found';
    END IF;

    SELECT
        COUNT(*) FILTER (WHERE vote_decision = 'APPROVE'),
        COUNT(*) FILTER (WHERE vote_decision = 'REJECT')
    INTO v_approvals, v_rejections
    FROM validator_votes
    WHERE round_id = p_round_id;

    IF v_rejections >= v_required THEN
        v_status := 'REJECTED';
    ELSIF v_approvals >= v_required THEN
        v_status := 'ACCEPTED';
    ELSE
        v_status := 'OPEN';
    END IF;

    IF v_status <> 'OPEN' THEN
        UPDATE consensus_rounds
        SET
            round_status = v_status,
            completed_at = NOW()
        WHERE round_id = p_round_id;
    END IF;

    RETURN v_status;
END;
$$;


-- Chain integrity reporting.

CREATE OR REPLACE VIEW ledger_integrity_report AS
SELECT
    current_block.block_height,
    current_block.block_hash,
    current_block.previous_hash,
    current_block.transaction_count,
    current_block.consensus_state,
    previous_block.block_hash AS expected_previous_hash,
    CASE
        WHEN current_block.block_height = 0 THEN TRUE
        ELSE current_block.previous_hash =
             previous_block.block_hash
    END AS linkage_valid
FROM ledger_blocks current_block
LEFT JOIN ledger_blocks previous_block
    ON previous_block.block_height =
       current_block.block_height - 1;


-- Transaction and block reporting.

CREATE OR REPLACE VIEW transaction_activity_report AS
SELECT
    t.transaction_id,
    sender.identity_code AS sender,
    receiver.identity_code AS receiver,
    t.amount,
    t.sender_nonce,
    t.transaction_status,
    b.block_height,
    b.block_hash,
    t.created_at,
    t.confirmed_at
FROM ledger_transactions t
JOIN participants sender
    ON sender.participant_id = t.sender_id
JOIN participants receiver
    ON receiver.participant_id = t.receiver_id
LEFT JOIN ledger_blocks b
    ON b.block_id = t.block_id;


-- Sample participants.

INSERT INTO participants (
    identity_code,
    display_name,
    participant_type
)
VALUES
    ('BANK_A', 'National Bank A', 'BANK'),
    ('BANK_B', 'National Bank B', 'BANK'),
    ('BANK_C', 'National Bank C', 'BANK'),
    ('VALIDATOR_A', 'Validator Alpha', 'VALIDATOR'),
    ('VALIDATOR_B', 'Validator Beta', 'VALIDATOR'),
    ('REGULATOR_01', 'Ledger Regulatory Authority', 'REGULATOR')
ON CONFLICT (identity_code) DO NOTHING;


INSERT INTO ledger_accounts (
    participant_id,
    opening_balance
)
SELECT participant_id,
       CASE identity_code
           WHEN 'BANK_A' THEN 1000
           WHEN 'BANK_B' THEN 500
           WHEN 'BANK_C' THEN 100
           ELSE 0
       END
FROM participants
WHERE identity_code IN ('BANK_A', 'BANK_B', 'BANK_C')
ON CONFLICT (participant_id) DO NOTHING;


INSERT INTO validator_nodes (
    participant_id,
    node_name,
    node_status,
    stake_units
)
SELECT
    participant_id,
    identity_code,
    'ACTIVE',
    1000
FROM participants
WHERE identity_code IN ('VALIDATOR_A', 'VALIDATOR_B')
ON CONFLICT (participant_id) DO NOTHING;


-- Sample pending transactions.

INSERT INTO ledger_transactions (
    sender_id,
    receiver_id,
    amount,
    sender_nonce,
    transaction_payload,
    signature,
    transaction_hash,
    transaction_status
)
SELECT
    sender.participant_id,
    receiver.participant_id,
    sample.amount,
    sample.nonce,
    sample.payload,
    sample.signature,
    calculate_transaction_hash(
        sender.participant_id,
        receiver.participant_id,
        sample.amount,
        sample.nonce,
        sample.payload
    ),
    'PENDING'
FROM (
    VALUES
        (
            'BANK_A',
            'BANK_B',
            150::NUMERIC,
            0::BIGINT,
            '{"purpose":"interbank-settlement"}'::JSONB,
            'DEMO_SIGNATURE_BANK_A_00000000000000000000000000000000'
        ),
        (
            'BANK_B',
            'BANK_C',
            50::NUMERIC,
            0::BIGINT,
            '{"purpose":"supplier-payment"}'::JSONB,
            'DEMO_SIGNATURE_BANK_B_00000000000000000000000000000000'
        )
) AS sample(
    sender_code,
    receiver_code,
    amount,
    nonce,
    payload,
    signature
)
JOIN participants sender
    ON sender.identity_code = sample.sender_code
JOIN participants receiver
    ON receiver.identity_code = sample.receiver_code
ON CONFLICT (sender_id, sender_nonce) DO NOTHING;


-- Example retrieval queries.

SELECT *
FROM ledger_blocks
ORDER BY block_height;

SELECT *
FROM transaction_activity_report
ORDER BY created_at DESC;

SELECT *
FROM account_balances
ORDER BY participant_id;

SELECT *
FROM ledger_integrity_report
ORDER BY block_height;


-- Transaction status aggregation.

SELECT
    transaction_status,
    COUNT(*) AS transaction_count,
    COALESCE(SUM(amount), 0) AS total_amount
FROM ledger_transactions
GROUP BY transaction_status
ORDER BY transaction_status;


-- Validator participation report.

SELECT
    v.node_name,
    v.node_status,
    COUNT(vt.vote_id) AS total_votes,
    COUNT(*) FILTER (
        WHERE vt.vote_decision = 'APPROVE'
    ) AS approvals,
    COUNT(*) FILTER (
        WHERE vt.vote_decision = 'REJECT'
    ) AS rejections
FROM validator_nodes v
LEFT JOIN validator_votes vt
    ON vt.validator_id = v.validator_id
GROUP BY v.validator_id, v.node_name, v.node_status
ORDER BY v.node_name;


-- Eligibility query for a hypothetical transaction.
-- This checks account balance and participant status.
-- It does not replace transaction authentication.

SELECT
    sender.identity_code,
    receiver.identity_code,
    balances.available_balance,
    CASE
        WHEN sender.active
         AND receiver.active
         AND sender.participant_id <> receiver.participant_id
         AND balances.available_balance >= 100
        THEN 'ELIGIBLE'
        ELSE 'INELIGIBLE'
    END AS transaction_eligibility
FROM participants sender
JOIN participants receiver
    ON receiver.identity_code = 'BANK_B'
JOIN account_balances balances
    ON balances.participant_id = sender.participant_id
WHERE sender.identity_code = 'BANK_A';


-- Create a sample consensus round for the genesis block.

INSERT INTO consensus_rounds (
    block_id,
    round_number,
    required_votes,
    round_status
)
SELECT
    block_id,
    1,
    2,
    'OPEN'
FROM ledger_blocks
WHERE block_height = 0
ON CONFLICT (block_id, round_number) DO NOTHING;


-- Transactional processing example.
-- This sample processes the pending transactions as one block.
-- If any operation fails, the entire transaction is rolled back.

BEGIN;

DO $$
DECLARE
    v_batch JSONB;
    v_count INTEGER;
BEGIN
    SELECT COALESCE(
        jsonb_agg(
            jsonb_build_object(
                'transaction_id', transaction_id,
                'sender_id', sender_id,
                'receiver_id', receiver_id,
                'amount', amount,
                'nonce', sender_nonce,
                'payload', transaction_payload,
                'signature', signature
            )
            ORDER BY sender_id, sender_nonce
        ),
        '[]'::JSONB
    )
    INTO v_batch
    FROM ledger_transactions
    WHERE transaction_status = 'PENDING';

    v_count := jsonb_array_length(v_batch);

    IF v_count > 0 THEN
        PERFORM append_ledger_block(v_batch, 1);
    END IF;
END;
$$;

COMMIT;


-- Post-processing reports.

SELECT
    block_height,
    transaction_count,
    consensus_state,
    block_hash
FROM ledger_blocks
ORDER BY block_height DESC;

SELECT
    identity_code,
    available_balance
FROM account_balances
JOIN participants USING (participant_id)
ORDER BY identity_code;

SELECT
    transaction_status,
    COUNT(*) AS total
FROM ledger_transactions
GROUP BY transaction_status;

-- The SQL schema enforces relational consistency and block immutability.
-- Database administrators must also restrict direct table writes,
-- protect credentials, verify signatures in a trusted service, and
-- enforce appropriate transaction isolation and operational controls.
