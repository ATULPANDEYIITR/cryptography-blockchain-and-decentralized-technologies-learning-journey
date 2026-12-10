-- ============================================================
-- INTRODUCTION TO BLOCKCHAIN
-- PostgreSQL relational blockchain implementation
-- PostgreSQL 14+
--
-- Implements:
--   1. Blockchain network management
--   2. Wallets and account identities
--   3. Transactions and mempool
--   4. Blocks and previous-hash linkage
--   5. SHA-256 hashing
--   6. Merkle roots
--   7. Proof-of-Work validation
--   8. Mining rewards
--   9. Transaction confirmation
--  10. Ledger accounting
--  11. Chain-integrity validation
--  12. Reporting and analytical queries
--
-- Important:
-- PostgreSQL stores and validates the educational ledger.
-- It is not a distributed consensus implementation.
-- Cryptographic signatures must be verified by an application
-- using an appropriate asymmetric cryptography implementation.
-- ============================================================

BEGIN;

CREATE EXTENSION IF NOT EXISTS pgcrypto;

CREATE SCHEMA IF NOT EXISTS blockchain;

SET search_path TO blockchain, public;

-- ============================================================
-- 1. DOMAIN TYPES
-- ============================================================

CREATE TYPE transaction_status AS ENUM (
    'PENDING',
    'CONFIRMED',
    'REJECTED'
);

CREATE TYPE block_status AS ENUM (
    'CREATED',
    'MINED',
    'VALIDATED',
    'INVALID'
);

CREATE TYPE network_status AS ENUM (
    'ACTIVE',
    'DEGRADED',
    'HALTED'
);

-- ============================================================
-- 2. NETWORK
-- ============================================================

CREATE TABLE networks (
    network_id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,

    network_name VARCHAR(100) NOT NULL UNIQUE,

    chain_id BIGINT NOT NULL UNIQUE,

    consensus_algorithm VARCHAR(40) NOT NULL
        CHECK (
            consensus_algorithm IN (
                'PROOF_OF_WORK',
                'PROOF_OF_STAKE',
                'EDUCATIONAL'
            )
        ),

    difficulty INTEGER NOT NULL DEFAULT 3
        CHECK (difficulty BETWEEN 1 AND 6),

    mining_reward NUMERIC(24, 8) NOT NULL DEFAULT 10
        CHECK (mining_reward > 0),

    status network_status NOT NULL DEFAULT 'ACTIVE',

    created_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP
);

-- ============================================================
-- 3. WALLETS
-- ============================================================

CREATE TABLE wallets (
    wallet_id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,

    network_id BIGINT NOT NULL
        REFERENCES networks(network_id),

    address VARCHAR(128) NOT NULL,

    public_key TEXT,

    created_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,

    UNIQUE (network_id, address),

    UNIQUE (network_id, wallet_id)
);

CREATE INDEX idx_wallet_address
    ON wallets(network_id, address);

-- Private keys are intentionally not stored in this database.

-- ============================================================
-- 4. BLOCKS
-- ============================================================

CREATE TABLE blocks (
    block_id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,

    network_id BIGINT NOT NULL
        REFERENCES networks(network_id),

    block_height BIGINT NOT NULL
        CHECK (block_height >= 0),

    previous_hash CHAR(64) NOT NULL,

    merkle_root CHAR(64) NOT NULL,

    block_hash CHAR(64) NOT NULL,

    nonce BIGINT NOT NULL DEFAULT 0
        CHECK (nonce >= 0),

    difficulty INTEGER NOT NULL
        CHECK (difficulty BETWEEN 1 AND 6),

    timestamp TIMESTAMPTZ NOT NULL,

    status block_status NOT NULL DEFAULT 'CREATED',

    UNIQUE (network_id, block_height),

    UNIQUE (network_id, block_hash),

    UNIQUE (network_id, block_id)
);

CREATE INDEX idx_blocks_network_height
    ON blocks(network_id, block_height DESC);

CREATE INDEX idx_blocks_timestamp
    ON blocks(timestamp DESC);

CREATE INDEX idx_blocks_status
    ON blocks(status);

-- ============================================================
-- 5. TRANSACTIONS
-- ============================================================

CREATE TABLE transactions (
    transaction_id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,

    network_id BIGINT NOT NULL
        REFERENCES networks(network_id),

    transaction_hash CHAR(64) NOT NULL,

    sender_wallet_id BIGINT NOT NULL,

    recipient_wallet_id BIGINT NOT NULL,

    amount NUMERIC(24, 8) NOT NULL
        CHECK (amount > 0),

    transaction_nonce BIGINT NOT NULL
        CHECK (transaction_nonce > 0),

    transaction_timestamp TIMESTAMPTZ NOT NULL,

    signature TEXT,

    status transaction_status NOT NULL DEFAULT 'PENDING',

    block_id BIGINT,

    created_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,

    FOREIGN KEY (network_id, sender_wallet_id)
        REFERENCES wallets(network_id, wallet_id),

    FOREIGN KEY (network_id, recipient_wallet_id)
        REFERENCES wallets(network_id, wallet_id),

    FOREIGN KEY (network_id, block_id)
        REFERENCES blocks(network_id, block_id),

    UNIQUE (network_id, transaction_hash),

    CHECK (sender_wallet_id <> recipient_wallet_id),

    CHECK (
        (status = 'PENDING' AND block_id IS NULL)
        OR
        (status = 'CONFIRMED' AND block_id IS NOT NULL)
        OR
        (status = 'REJECTED' AND block_id IS NULL)
    )
);

CREATE INDEX idx_transactions_pending
    ON transactions(network_id, created_at)
    WHERE status = 'PENDING';

CREATE INDEX idx_transactions_block
    ON transactions(block_id)
    WHERE block_id IS NOT NULL;

CREATE INDEX idx_transactions_sender
    ON transactions(network_id, sender_wallet_id);

CREATE INDEX idx_transactions_recipient
    ON transactions(network_id, recipient_wallet_id);

-- ============================================================
-- 6. BLOCK TRANSACTION MEMBERSHIP
-- ============================================================

CREATE TABLE block_transactions (
    network_id BIGINT NOT NULL,

    block_id BIGINT NOT NULL,

    transaction_id BIGINT NOT NULL,

    transaction_position INTEGER NOT NULL
        CHECK (transaction_position >= 0),

    PRIMARY KEY (block_id, transaction_position),

    UNIQUE (block_id, transaction_id),

    FOREIGN KEY (network_id, block_id)
        REFERENCES blocks(network_id, block_id),

    FOREIGN KEY (transaction_id)
        REFERENCES transactions(transaction_id)
);

CREATE INDEX idx_block_transactions_transaction
    ON block_transactions(transaction_id);

-- ============================================================
-- 7. HASH AND MERKLE FUNCTIONS
-- ============================================================

CREATE OR REPLACE FUNCTION calculate_block_hash(
    p_height BIGINT,
    p_timestamp TIMESTAMPTZ,
    p_previous_hash CHAR(64),
    p_merkle_root CHAR(64),
    p_difficulty INTEGER,
    p_nonce BIGINT
)
RETURNS CHAR(64)
LANGUAGE SQL
IMMUTABLE
STRICT
AS $$
    SELECT encode(
        digest(
            p_height::TEXT || '|' ||
            to_char(
                p_timestamp AT TIME ZONE 'UTC',
                'YYYY-MM-DD"T"HH24:MI:SS.US'
            ) || '|' ||
            p_previous_hash || '|' ||
            p_merkle_root || '|' ||
            p_difficulty::TEXT || '|' ||
            p_nonce::TEXT,
            'sha256'
        ),
        'hex'
    )::CHAR(64);
$$;

CREATE OR REPLACE FUNCTION calculate_merkle_root(
    p_transaction_hashes CHAR(64)[]
)
RETURNS CHAR(64)
LANGUAGE plpgsql
IMMUTABLE
AS $$
DECLARE
    v_level TEXT[];
    v_next TEXT[];
    v_index INTEGER;
    v_count INTEGER;
BEGIN
    IF p_transaction_hashes IS NULL
       OR cardinality(p_transaction_hashes) = 0 THEN

        RETURN encode(
            digest('EMPTY_MERKLE_TREE', 'sha256'),
            'hex'
        )::CHAR(64);
    END IF;

    SELECT array_agg(value::TEXT ORDER BY ordinality)
    INTO v_level
    FROM unnest(p_transaction_hashes)
         WITH ORDINALITY AS item(value, ordinality);

    WHILE cardinality(v_level) > 1 LOOP

        v_count := cardinality(v_level);

        IF v_count % 2 = 1 THEN
            v_level := array_append(v_level, v_level[v_count]);
            v_count := v_count + 1;
        END IF;

        v_next := ARRAY[]::TEXT[];

        v_index := 1;

        WHILE v_index <= v_count LOOP
            v_next := array_append(
                v_next,
                encode(
                    digest(
                        v_level[v_index] || v_level[v_index + 1],
                        'sha256'
                    ),
                    'hex'
                )
            );

            v_index := v_index + 2;
        END LOOP;

        v_level := v_next;

    END LOOP;

    RETURN v_level[1]::CHAR(64);
END;
$$;

-- ============================================================
-- 8. BLOCK VALIDATION FUNCTION
-- ============================================================

CREATE OR REPLACE FUNCTION validate_block(
    p_block_id BIGINT
)
RETURNS BOOLEAN
LANGUAGE plpgsql
AS $$
DECLARE
    v_block blocks%ROWTYPE;
    v_network networks%ROWTYPE;
    v_expected_hash CHAR(64);
    v_expected_merkle CHAR(64);
    v_actual_previous CHAR(64);
    v_transaction_count INTEGER;
    v_target TEXT;
BEGIN
    SELECT *
    INTO v_block
    FROM blocks
    WHERE block_id = p_block_id;

    IF NOT FOUND THEN
        RETURN FALSE;
    END IF;

    SELECT *
    INTO v_network
    FROM networks
    WHERE network_id = v_block.network_id;

    IF NOT FOUND THEN
        RETURN FALSE;
    END IF;

    -- Genesis block has a fixed previous-hash value.
    IF v_block.block_height = 0 THEN

        IF v_block.previous_hash <> repeat('0', 64)::CHAR(64) THEN
            RETURN FALSE;
        END IF;

    ELSE

        SELECT block_hash
        INTO v_actual_previous
        FROM blocks
        WHERE network_id = v_block.network_id
          AND block_height = v_block.block_height - 1;

        IF NOT FOUND THEN
            RETURN FALSE;
        END IF;

        IF v_block.previous_hash <> v_actual_previous THEN
            RETURN FALSE;
        END IF;

    END IF;

    -- Transaction hashes must be ordered by their block positions.
    SELECT
        count(*)::INTEGER,
        calculate_merkle_root(
            COALESCE(
                array_agg(
                    t.transaction_hash
                    ORDER BY bt.transaction_position
                ),
                ARRAY[]::CHAR(64)[]
            )
        )
    INTO
        v_transaction_count,
        v_expected_merkle
    FROM block_transactions bt
    JOIN transactions t
        ON t.transaction_id = bt.transaction_id
    WHERE bt.block_id = p_block_id;

    IF v_expected_merkle <> v_block.merkle_root THEN
        RETURN FALSE;
    END IF;

    -- Recalculate the block hash.
    v_expected_hash := calculate_block_hash(
        v_block.block_height,
        v_block.timestamp,
        v_block.previous_hash,
        v_block.merkle_root,
        v_block.difficulty,
        v_block.nonce
    );

    IF v_expected_hash <> v_block.block_hash THEN
        RETURN FALSE;
    END IF;

    -- Validate Proof-of-Work.
    v_target := repeat('0', v_block.difficulty);

    IF left(v_block.block_hash::TEXT, v_block.difficulty)
       <> v_target THEN
        RETURN FALSE;
    END IF;

    RETURN TRUE;
END;
$$;

-- ============================================================
-- 9. TRANSACTION INTEGRITY TRIGGER
-- ============================================================

CREATE OR REPLACE FUNCTION enforce_transaction_integrity()
RETURNS TRIGGER
LANGUAGE plpgsql
AS $$
BEGIN
    IF TG_OP = 'DELETE' THEN

        IF OLD.status = 'CONFIRMED' THEN
            RAISE EXCEPTION
                'Confirmed transactions cannot be deleted';
        END IF;

        RETURN OLD;
    END IF;

    IF TG_OP = 'UPDATE' THEN

        IF OLD.status = 'CONFIRMED' THEN
            RAISE EXCEPTION
                'Confirmed transactions are immutable';
        END IF;

        IF (
            NEW.network_id,
            NEW.transaction_hash,
            NEW.sender_wallet_id,
            NEW.recipient_wallet_id,
            NEW.amount,
            NEW.transaction_nonce,
            NEW.transaction_timestamp
        ) IS DISTINCT FROM (
            OLD.network_id,
            OLD.transaction_hash,
            OLD.sender_wallet_id,
            OLD.recipient_wallet_id,
            OLD.amount,
            OLD.transaction_nonce,
            OLD.transaction_timestamp
        ) THEN
            RAISE EXCEPTION
                'Transaction content cannot be modified';
        END IF;

    END IF;

    RETURN NEW;
END;
$$;

CREATE TRIGGER trg_transaction_integrity
BEFORE UPDATE OR DELETE ON transactions
FOR EACH ROW
EXECUTE FUNCTION enforce_transaction_integrity();

-- ============================================================
-- 10. BLOCK INTEGRITY TRIGGER
-- ============================================================

CREATE OR REPLACE FUNCTION enforce_block_integrity()
RETURNS TRIGGER
LANGUAGE plpgsql
AS $$
DECLARE
    v_previous blocks%ROWTYPE;
BEGIN
    IF TG_OP = 'UPDATE' THEN

        IF OLD.status IN ('MINED', 'VALIDATED') THEN
            RAISE EXCEPTION
                'Mined or validated blocks cannot be modified';
        END IF;

    END IF;

    IF TG_OP = 'INSERT' THEN

        IF NEW.block_height = 0 THEN

            IF EXISTS (
                SELECT 1
                FROM blocks
                WHERE network_id = NEW.network_id
                  AND block_height = 0
            ) THEN
                RAISE EXCEPTION
                    'Genesis block already exists';
            END IF;

            IF NEW.previous_hash <> repeat('0', 64)::CHAR(64) THEN
                RAISE EXCEPTION
                    'Invalid genesis previous hash';
            END IF;

        ELSE

            SELECT *
            INTO v_previous
            FROM blocks
            WHERE network_id = NEW.network_id
            ORDER BY block_height DESC
            LIMIT 1
            FOR UPDATE;

            IF NOT FOUND THEN
                RAISE EXCEPTION
                    'Genesis block must exist first';
            END IF;

            IF NEW.block_height <> v_previous.block_height + 1 THEN
                RAISE EXCEPTION
                    'Block height must increase sequentially';
            END IF;

            IF NEW.previous_hash <> v_previous.block_hash THEN
                RAISE EXCEPTION
                    'Previous hash does not match latest block';
            END IF;

            IF NEW.timestamp < v_previous.timestamp THEN
                RAISE EXCEPTION
                    'Block timestamp cannot move backwards';
            END IF;

        END IF;

    END IF;

    RETURN NEW;
END;
$$;

CREATE TRIGGER trg_block_integrity
BEFORE INSERT OR UPDATE ON blocks
FOR EACH ROW
EXECUTE FUNCTION enforce_block_integrity();

-- ============================================================
-- 11. CONFIRMATION FUNCTION
-- ============================================================

CREATE OR REPLACE FUNCTION confirm_transaction(
    p_transaction_id BIGINT,
    p_block_id BIGINT
)
RETURNS VOID
LANGUAGE plpgsql
AS $$
DECLARE
    v_block blocks%ROWTYPE;
    v_transaction transactions%ROWTYPE;
BEGIN
    SELECT *
    INTO v_block
    FROM blocks
    WHERE block_id = p_block_id
    FOR UPDATE;

    IF NOT FOUND THEN
        RAISE EXCEPTION 'Block not found';
    END IF;

    SELECT *
    INTO v_transaction
    FROM transactions
    WHERE transaction_id = p_transaction_id
    FOR UPDATE;

    IF NOT FOUND THEN
        RAISE EXCEPTION 'Transaction not found';
    END IF;

    IF v_transaction.network_id <> v_block.network_id THEN
        RAISE EXCEPTION 'Network mismatch';
    END IF;

    IF v_transaction.status <> 'PENDING' THEN
        RAISE EXCEPTION 'Transaction is not pending';
    END IF;

    INSERT INTO block_transactions (
        network_id,
        block_id,
        transaction_id,
        transaction_position
    )
    VALUES (
        v_block.network_id,
        p_block_id,
        p_transaction_id,
        (
            SELECT count(*)::INTEGER
            FROM block_transactions
            WHERE block_id = p_block_id
        )
    );

    UPDATE transactions
    SET
        status = 'CONFIRMED',
        block_id = p_block_id
    WHERE transaction_id = p_transaction_id;

END;
$$;

-- ============================================================
-- 12. CHAIN VALIDATION FUNCTION
-- ============================================================

CREATE OR REPLACE FUNCTION validate_chain(
    p_network_id BIGINT
)
RETURNS TABLE (
    block_height BIGINT,
    block_hash CHAR(64),
    validation_result BOOLEAN,
    validation_message TEXT
)
LANGUAGE plpgsql
AS $$
DECLARE
    v_block RECORD;
    v_expected_height BIGINT := 0;
    v_previous_hash CHAR(64);
    v_valid BOOLEAN;
BEGIN
    FOR v_block IN
        SELECT *
        FROM blocks
        WHERE network_id = p_network_id
        ORDER BY blocks.block_height
    LOOP

        IF v_block.block_height <> v_expected_height THEN

            block_height := v_block.block_height;
            block_hash := v_block.block_hash;
            validation_result := FALSE;
            validation_message := 'Block height sequence failure';

            RETURN NEXT;

            RETURN;
        END IF;

        v_valid := validate_block(v_block.block_id);

        IF NOT v_valid THEN

            block_height := v_block.block_height;
            block_hash := v_block.block_hash;
            validation_result := FALSE;
            validation_message := 'Block integrity validation failed';

            RETURN NEXT;

            RETURN;
        END IF;

        block_height := v_block.block_height;
        block_hash := v_block.block_hash;
        validation_result := TRUE;
        validation_message := 'Block validated';

        RETURN NEXT;

        v_previous_hash := v_block.block_hash;
        v_expected_height := v_expected_height + 1;

    END LOOP;

    IF v_expected_height = 0 THEN

        block_height := -1;
        block_hash := repeat('0', 64)::CHAR(64);
        validation_result := FALSE;
        validation_message := 'No blocks found';

        RETURN NEXT;
    END IF;

END;
$$;

-- ============================================================
-- 13. BALANCE VIEW
-- ============================================================

CREATE OR REPLACE VIEW wallet_balances AS
SELECT
    w.network_id,
    w.wallet_id,
    w.address,

    COALESCE(
        SUM(
            CASE
                WHEN t.recipient_wallet_id = w.wallet_id
                THEN t.amount

                WHEN t.sender_wallet_id = w.wallet_id
                THEN -t.amount

                ELSE 0
            END
        ),
        0
    ) AS confirmed_balance

FROM wallets w

LEFT JOIN transactions t
    ON t.network_id = w.network_id
   AND (
       t.sender_wallet_id = w.wallet_id
       OR t.recipient_wallet_id = w.wallet_id
   )
   AND t.status = 'CONFIRMED'

GROUP BY
    w.network_id,
    w.wallet_id,
    w.address;

-- ============================================================
-- 14. BLOCK STATISTICS VIEW
-- ============================================================

CREATE OR REPLACE VIEW block_statistics AS
SELECT
    b.network_id,
    b.block_height,
    b.block_hash,
    b.difficulty,
    b.timestamp,
    count(bt.transaction_id) AS transaction_count,
    COALESCE(sum(t.amount), 0) AS transaction_volume

FROM blocks b

LEFT JOIN block_transactions bt
    ON bt.block_id = b.block_id

LEFT JOIN transactions t
    ON t.transaction_id = bt.transaction_id

GROUP BY
    b.network_id,
    b.block_height,
    b.block_hash,
    b.difficulty,
    b.timestamp;

-- ============================================================
-- 15. SAMPLE NETWORK
-- ============================================================

INSERT INTO networks (
    network_name,
    chain_id,
    consensus_algorithm,
    difficulty,
    mining_reward
)
VALUES (
    'EDUCATIONAL_MAINNET',
    10001,
    'PROOF_OF_WORK',
    3,
    10.00000000
);

INSERT INTO wallets (
    network_id,
    address,
    public_key
)
VALUES
    (1, 'Alice', 'PUBLIC_KEY_ALICE'),
    (1, 'Bob', 'PUBLIC_KEY_BOB'),
    (1, 'Charlie', 'PUBLIC_KEY_CHARLIE'),
    (1, 'David', 'PUBLIC_KEY_DAVID'),
    (1, 'Miner01', 'PUBLIC_KEY_MINER01'),
    (1, 'Eve', 'PUBLIC_KEY_EVE');

-- ============================================================
-- 16. GENESIS BLOCK
-- ============================================================

DO $$
DECLARE
    v_timestamp TIMESTAMPTZ :=
        '2023-11-14 22:13:20+00'::TIMESTAMPTZ;

    v_previous CHAR(64) := repeat('0', 64)::CHAR(64);

    v_merkle CHAR(64);

    v_hash CHAR(64);

    v_nonce BIGINT := 0;

    v_difficulty INTEGER := 3;

BEGIN
    v_merkle := calculate_merkle_root(ARRAY[]::CHAR(64)[]);

    LOOP

        v_hash := calculate_block_hash(
            0,
            v_timestamp,
            v_previous,
            v_merkle,
            v_difficulty,
            v_nonce
        );

        EXIT WHEN left(v_hash::TEXT, v_difficulty) =
                  repeat('0', v_difficulty);

        v_nonce := v_nonce + 1;

    END LOOP;

    INSERT INTO blocks (
        network_id,
        block_height,
        previous_hash,
        merkle_root,
        block_hash,
        nonce,
        difficulty,
        timestamp,
        status
    )
    VALUES (
        1,
        0,
        v_previous,
        v_merkle,
        v_hash,
        v_nonce,
        v_difficulty,
        v_timestamp,
        'MINED'
    );

END;
$$;

-- ============================================================
-- 17. SAMPLE PENDING TRANSACTIONS
-- ============================================================

INSERT INTO transactions (
    network_id,
    transaction_hash,
    sender_wallet_id,
    recipient_wallet_id,
    amount,
    transaction_nonce,
    transaction_timestamp,
    signature,
    status
)
VALUES
(
    1,
    encode(digest('ALICE_TO_BOB_001', 'sha256'), 'hex'),
    1,
    2,
    25.50000000,
    1,
    CURRENT_TIMESTAMP,
    'SIGNATURE_ALICE_001',
    'PENDING'
),
(
    1,
    encode(digest('BOB_TO_CHARLIE_001', 'sha256'), 'hex'),
    2,
    3,
    5.25000000,
    2,
    CURRENT_TIMESTAMP,
    'SIGNATURE_BOB_001',
    'PENDING'
),
(
    1,
    encode(digest('CHARLIE_TO_DAVID_001', 'sha256'), 'hex'),
    3,
    4,
    2.00000000,
    3,
    CURRENT_TIMESTAMP,
    'SIGNATURE_CHARLIE_001',
    'PENDING'
);

-- ============================================================
-- 18. MINE SAMPLE BLOCK
-- ============================================================

DO $$
DECLARE
    v_block_id BIGINT;

    v_timestamp TIMESTAMPTZ := CURRENT_TIMESTAMP;

    v_previous CHAR(64);

    v_merkle CHAR(64);

    v_hash CHAR(64);

    v_nonce BIGINT := 0;

    v_difficulty INTEGER := 3;

    v_transaction_hashes CHAR(64)[];

    v_transaction RECORD;

    v_position INTEGER := 0;

    v_network_reward NUMERIC(24, 8);

    v_miner_id BIGINT;

BEGIN
    SELECT block_hash
    INTO v_previous
    FROM blocks
    WHERE network_id = 1
    ORDER BY block_height DESC
    LIMIT 1;

    SELECT difficulty, mining_reward
    INTO v_difficulty, v_network_reward
    FROM networks
    WHERE network_id = 1;

    SELECT wallet_id
    INTO v_miner_id
    FROM wallets
    WHERE network_id = 1
      AND address = 'Miner01';

    -- Create a reward transaction.
    INSERT INTO transactions (
        network_id,
        transaction_hash,
        sender_wallet_id,
        recipient_wallet_id,
        amount,
        transaction_nonce,
        transaction_timestamp,
        signature,
        status
    )
    VALUES (
        1,
        encode(digest('MINING_REWARD_BLOCK_1', 'sha256'), 'hex'),
        (
            SELECT wallet_id
            FROM wallets
            WHERE network_id = 1
              AND address = 'Eve'
        ),
        v_miner_id,
        v_network_reward,
        100,
        v_timestamp,
        'NETWORK_REWARD',
        'PENDING'
    );

    SELECT array_agg(
        transaction_hash
        ORDER BY transaction_id
    )
    INTO v_transaction_hashes
    FROM transactions
    WHERE network_id = 1
      AND status = 'PENDING';

    v_merkle := calculate_merkle_root(v_transaction_hashes);

    -- Educational mining: search nonce values until the hash
    -- satisfies the configured leading-zero requirement.
    LOOP

        v_hash := calculate_block_hash(
            1,
            v_timestamp,
            v_previous,
            v_merkle,
            v_difficulty,
            v_nonce
        );

        EXIT WHEN left(v_hash::TEXT, v_difficulty) =
                  repeat('0', v_difficulty);

        v_nonce := v_nonce + 1;

    END LOOP;

    INSERT INTO blocks (
        network_id,
        block_height,
        previous_hash,
        merkle_root,
        block_hash,
        nonce,
        difficulty,
        timestamp,
        status
    )
    VALUES (
        1,
        1,
        v_previous,
        v_merkle,
        v_hash,
        v_nonce,
        v_difficulty,
        v_timestamp,
        'MINED'
    )
    RETURNING block_id INTO v_block_id;

    FOR v_transaction IN
        SELECT transaction_id
        FROM transactions
        WHERE network_id = 1
          AND status = 'PENDING'
        ORDER BY transaction_id
    LOOP

        INSERT INTO block_transactions (
            network_id,
            block_id,
            transaction_id,
            transaction_position
        )
        VALUES (
            1,
            v_block_id,
            v_transaction.transaction_id,
            v_position
        );

        UPDATE transactions
        SET
            status = 'CONFIRMED',
            block_id = v_block_id
        WHERE transaction_id = v_transaction.transaction_id;

        v_position := v_position + 1;

    END LOOP;

    IF NOT validate_block(v_block_id) THEN
        RAISE EXCEPTION 'Newly mined block failed validation';
    END IF;

    UPDATE blocks
    SET status = 'VALIDATED'
    WHERE block_id = v_block_id;

END;
$$;

-- ============================================================
-- 19. RETRIEVAL QUERIES
-- ============================================================

-- Retrieve the blockchain in chronological order.
SELECT
    block_height,
    block_hash,
    previous_hash,
    merkle_root,
    nonce,
    difficulty,
    status
FROM blocks
WHERE network_id = 1
ORDER BY block_height;

-- Retrieve transaction details.
SELECT
    t.transaction_hash,
    sender.address AS sender,
    recipient.address AS recipient,
    t.amount,
    t.status,
    t.transaction_timestamp,
    t.block_id
FROM transactions t
JOIN wallets sender
    ON sender.wallet_id = t.sender_wallet_id
JOIN wallets recipient
    ON recipient.wallet_id = t.recipient_wallet_id
WHERE t.network_id = 1
ORDER BY t.transaction_id;

-- ============================================================
-- 20. BALANCE REPORTING
-- ============================================================

SELECT
    address,
    confirmed_balance
FROM wallet_balances
WHERE network_id = 1
ORDER BY address;

-- ============================================================
-- 21. PENDING TRANSACTION REPORT
-- ============================================================

SELECT
    transaction_id,
    transaction_hash,
    amount,
    created_at
FROM transactions
WHERE network_id = 1
  AND status = 'PENDING'
ORDER BY created_at;

-- ============================================================
-- 22. BLOCK ANALYTICS
-- ============================================================

SELECT
    block_height,
    transaction_count,
    transaction_volume,
    difficulty,
    timestamp
FROM block_statistics
WHERE network_id = 1
ORDER BY block_height;

-- ============================================================
-- 23. CHAIN VALIDATION REPORT
-- ============================================================

SELECT *
FROM validate_chain(1);

-- ============================================================
-- 24. TRANSACTION ELIGIBILITY CHECK
-- ============================================================

-- The following query identifies transactions that are
-- pending, have valid wallet relationships, and belong to an
-- active network. It does not establish signature authenticity
-- or sufficient account funds.

SELECT
    t.transaction_id,
    sender.address AS sender,
    recipient.address AS recipient,
    t.amount,
    n.network_name,
    n.status AS network_status,

    CASE
        WHEN t.status <> 'PENDING'
            THEN 'NOT_PENDING'

        WHEN n.status <> 'ACTIVE'
            THEN 'NETWORK_UNAVAILABLE'

        WHEN t.amount <= 0
            THEN 'INVALID_AMOUNT'

        ELSE 'ELIGIBLE_FOR_APPLICATION_VALIDATION'
    END AS eligibility

FROM transactions t

JOIN networks n
    ON n.network_id = t.network_id

JOIN wallets sender
    ON sender.wallet_id = t.sender_wallet_id

JOIN wallets recipient
    ON recipient.wallet_id = t.recipient_wallet_id

WHERE t.network_id = 1;

-- ============================================================
-- 25. AGGREGATION REPORT
-- ============================================================

SELECT
    n.network_name,
    count(DISTINCT b.block_id) AS total_blocks,
    count(DISTINCT t.transaction_id) AS total_transactions,
    COALESCE(sum(t.amount), 0) AS total_transaction_volume,
    count(DISTINCT CASE
        WHEN t.status = 'PENDING'
        THEN t.transaction_id
    END) AS pending_transactions,
    count(DISTINCT CASE
        WHEN t.status = 'CONFIRMED'
        THEN t.transaction_id
    END) AS confirmed_transactions

FROM networks n

LEFT JOIN blocks b
    ON b.network_id = n.network_id

LEFT JOIN transactions t
    ON t.network_id = n.network_id

GROUP BY n.network_id, n.network_name;

-- ============================================================
-- 26. VALIDATION FAILURE EXAMPLE
-- ============================================================

-- This transaction is rejected by the CHECK constraint.
-- Run separately if testing a constraint violation.

-- INSERT INTO transactions (
--     network_id,
--     transaction_hash,
--     sender_wallet_id,
--     recipient_wallet_id,
--     amount,
--     transaction_nonce,
--     transaction_timestamp
-- )
-- VALUES (
--     1,
--     encode(digest('INVALID_TRANSACTION', 'sha256'), 'hex'),
--     1,
--     2,
--     -100,
--     999,
--     CURRENT_TIMESTAMP
-- );

-- ============================================================
-- 27. TRANSACTIONAL FAILURE HANDLING
-- ============================================================

-- Demonstrates atomicity. The savepoint allows the invalid
-- operation to be rolled back without affecting the outer
-- transaction.

BEGIN;

SAVEPOINT blockchain_test;

DO $$
BEGIN
    IF EXISTS (
        SELECT 1
        FROM blocks
        WHERE network_id = 1
          AND block_height = 999
    ) THEN
        RAISE EXCEPTION 'Test block already exists';
    END IF;
END;
$$;

ROLLBACK TO SAVEPOINT blockchain_test;

COMMIT;

-- ============================================================
-- 28. DATABASE GOVERNANCE
-- ============================================================

-- Confirmed transaction rows cannot be changed or deleted.
-- Mined and validated block rows cannot be changed.
-- Application roles should not receive unrestricted UPDATE,
-- DELETE, or TRUNCATE permissions on ledger tables.
--
-- Production deployment should use:
-- - Separate application and database-owner roles.
-- - TLS connections.
-- - Restricted table permissions.
-- - External asymmetric signature verification.
-- - Durable backups and recovery testing.
-- - Independent consensus validation.
-- - Append-only audit records.
--
-- The sample database uses one network and one database writer.
-- It does not provide distributed consensus or fork resolution.

-- ============================================================
-- 29. FINAL NETWORK REPORT
-- ============================================================

SELECT
    n.network_name,
    n.chain_id,
    n.consensus_algorithm,
    n.difficulty,
    n.mining_reward,
    n.status,
    count(DISTINCT b.block_id) AS block_count,
    count(DISTINCT t.transaction_id) AS transaction_count
FROM networks n
LEFT JOIN blocks b
    ON b.network_id = n.network_id
LEFT JOIN transactions t
    ON t.network_id = n.network_id
GROUP BY
    n.network_id,
    n.network_name,
    n.chain_id,
    n.consensus_algorithm,
    n.difficulty,
    n.mining_reward,
    n.status;

COMMIT;
