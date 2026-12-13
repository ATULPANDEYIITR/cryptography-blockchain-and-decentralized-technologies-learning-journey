/*
 * BLOCKCHAIN HASH DEMONSTRATION
 * PostgreSQL 14+
 *
 * Features:
 * 1. SHA-256 transaction hashing.
 * 2. Merkle root calculation.
 * 3. Previous-block hash linking.
 * 4. Block integrity verification.
 * 5. Tampering detection.
 *
 * Requirement:
 * CREATE EXTENSION pgcrypto;
 */

CREATE EXTENSION IF NOT EXISTS pgcrypto;

DROP SCHEMA IF EXISTS blockchain_demo CASCADE;

CREATE SCHEMA blockchain_demo;

SET search_path TO blockchain_demo, public;

-- Store blockchain blocks.

CREATE TABLE blocks (
    block_index BIGINT PRIMARY KEY,
    created_at TIMESTAMPTZ NOT NULL,
    transactions JSONB NOT NULL,
    previous_hash CHAR(64) NOT NULL,
    merkle_root CHAR(64) NOT NULL,
    nonce BIGINT NOT NULL DEFAULT 0,
    block_hash CHAR(64) NOT NULL,

    CONSTRAINT valid_block_index
        CHECK (block_index >= 0),

    CONSTRAINT valid_nonce
        CHECK (nonce >= 0),

    CONSTRAINT valid_previous_hash
        CHECK (previous_hash ~ '^[0-9a-f]{64}$'),

    CONSTRAINT valid_merkle_root
        CHECK (merkle_root ~ '^[0-9a-f]{64}$'),

    CONSTRAINT valid_block_hash
        CHECK (block_hash ~ '^[0-9a-f]{64}$'),

    CONSTRAINT transactions_are_array
        CHECK (jsonb_typeof(transactions) = 'array')
);

-- Convert text to SHA-256 hexadecimal.

CREATE OR REPLACE FUNCTION sha256_hex(input_text TEXT)
RETURNS TEXT
LANGUAGE SQL
IMMUTABLE
STRICT
PARALLEL SAFE
AS $$
    SELECT encode(
        digest(convert_to(input_text, 'UTF8'), 'sha256'),
        'hex'
    );
$$;

-- Calculate Merkle root from a JSON transaction array.
-- Odd nodes are duplicated at each tree level.

CREATE OR REPLACE FUNCTION calculate_merkle_root(
    transaction_list JSONB
)
RETURNS TEXT
LANGUAGE plpgsql
IMMUTABLE
AS $$
DECLARE
    current_level TEXT[];
    next_level TEXT[];
    item JSONB;
    i INTEGER;
    item_count INTEGER;
BEGIN
    IF transaction_list IS NULL
       OR jsonb_typeof(transaction_list) <> 'array' THEN
        RAISE EXCEPTION 'Transactions must be a JSON array.';
    END IF;

    item_count := jsonb_array_length(transaction_list);

    IF item_count = 0 THEN
        RETURN sha256_hex('');
    END IF;

    IF item_count > 1000 THEN
        RAISE EXCEPTION 'Maximum 1000 transactions allowed.';
    END IF;

    current_level := ARRAY[]::TEXT[];

    FOR item IN
        SELECT value
        FROM jsonb_array_elements(transaction_list)
    LOOP
        IF jsonb_typeof(item) <> 'string'
           OR btrim(item #>> '{}') = '' THEN
            RAISE EXCEPTION
                'Transactions must contain non-empty strings.';
        END IF;

        current_level := array_append(
            current_level,
            sha256_hex(item #>> '{}')
        );
    END LOOP;

    WHILE cardinality(current_level) > 1 LOOP

        IF cardinality(current_level) % 2 = 1 THEN
            current_level := array_append(
                current_level,
                current_level[cardinality(current_level)]
            );
        END IF;

        next_level := ARRAY[]::TEXT[];

        FOR i IN 1..cardinality(current_level) BY 2 LOOP
            next_level := array_append(
                next_level,
                encode(
                    digest(
                        decode(current_level[i], 'hex') ||
                        decode(current_level[i + 1], 'hex'),
                        'sha256'
                    ),
                    'hex'
                )
            );
        END LOOP;

        current_level := next_level;
    END LOOP;

    RETURN current_level[1];
END;
$$;

-- Calculate the block hash from its canonical database values.

CREATE OR REPLACE FUNCTION calculate_block_hash(
    p_index BIGINT,
    p_timestamp TIMESTAMPTZ,
    p_transactions JSONB,
    p_previous_hash TEXT,
    p_merkle_root TEXT,
    p_nonce BIGINT
)
RETURNS TEXT
LANGUAGE SQL
IMMUTABLE
STRICT
PARALLEL SAFE
AS $$
    SELECT encode(
        digest(
            convert_to(
                jsonb_build_object(
                    'index', p_index,
                    'timestamp', to_char(
                        p_timestamp AT TIME ZONE 'UTC',
                        'YYYY-MM-DD"T"HH24:MI:SS.US"Z"'
                    ),
                    'transactions', p_transactions,
                    'previous_hash', p_previous_hash,
                    'merkle_root', p_merkle_root,
                    'nonce', p_nonce
                )::TEXT,
                'UTF8'
            ),
            'sha256'
        ),
        'hex'
    );
$$;

-- Insert a block with automatic previous-hash linking.

CREATE OR REPLACE FUNCTION add_block(
    transaction_list JSONB
)
RETURNS BIGINT
LANGUAGE plpgsql
AS $$
DECLARE
    next_index BIGINT;
    previous_hash_value TEXT;
    root_value TEXT;
    timestamp_value TIMESTAMPTZ;
    calculated_hash TEXT;
BEGIN
    IF transaction_list IS NULL
       OR jsonb_typeof(transaction_list) <> 'array'
       OR jsonb_array_length(transaction_list) = 0 THEN
        RAISE EXCEPTION
            'Transactions must be a non-empty JSON array.';
    END IF;

    IF jsonb_array_length(transaction_list) > 1000 THEN
        RAISE EXCEPTION 'Transaction limit exceeded.';
    END IF;

    -- Serialize block creation to prevent concurrent chain forks.
    PERFORM pg_advisory_xact_lock(8675309);

    SELECT COALESCE(MAX(block_index), -1) + 1
    INTO next_index
    FROM blocks;

    IF next_index = 0 THEN
        previous_hash_value := repeat('0', 64);
    ELSE
        SELECT block_hash
        INTO previous_hash_value
        FROM blocks
        WHERE block_index = next_index - 1;
    END IF;

    IF previous_hash_value IS NULL THEN
        RAISE EXCEPTION 'Previous block is missing.';
    END IF;

    root_value := calculate_merkle_root(transaction_list);
    timestamp_value := clock_timestamp();

    calculated_hash := calculate_block_hash(
        next_index,
        timestamp_value,
        transaction_list,
        previous_hash_value,
        root_value,
        0
    );

    INSERT INTO blocks (
        block_index,
        created_at,
        transactions,
        previous_hash,
        merkle_root,
        nonce,
        block_hash
    )
    VALUES (
        next_index,
        timestamp_value,
        transaction_list,
        previous_hash_value,
        root_value,
        0,
        calculated_hash
    );

    RETURN next_index;
END;
$$;

-- Verify every block and its connection to the previous block.

CREATE OR REPLACE FUNCTION verify_blockchain()
RETURNS TABLE (
    is_valid BOOLEAN,
    invalid_block BIGINT,
    verification_message TEXT
)
LANGUAGE plpgsql
AS $$
DECLARE
    block_record RECORD;
    expected_previous TEXT := repeat('0', 64);
    expected_hash TEXT;
    expected_root TEXT;
    expected_index BIGINT := 0;
BEGIN
    FOR block_record IN
        SELECT *
        FROM blocks
        ORDER BY block_index
    LOOP
        IF block_record.block_index <> expected_index THEN
            RETURN QUERY SELECT
                FALSE,
                block_record.block_index,
                'Missing or invalid block index.';
            RETURN;
        END IF;

        IF block_record.previous_hash <> expected_previous THEN
            RETURN QUERY SELECT
                FALSE,
                block_record.block_index,
                'Previous hash mismatch.';
            RETURN;
        END IF;

        expected_root := calculate_merkle_root(
            block_record.transactions
        );

        IF block_record.merkle_root <> expected_root THEN
            RETURN QUERY SELECT
                FALSE,
                block_record.block_index,
                'Merkle root mismatch.';
            RETURN;
        END IF;

        expected_hash := calculate_block_hash(
            block_record.block_index,
            block_record.created_at,
            block_record.transactions,
            block_record.previous_hash,
            block_record.merkle_root,
            block_record.nonce
        );

        IF block_record.block_hash <> expected_hash THEN
            RETURN QUERY SELECT
                FALSE,
                block_record.block_index,
                'Block hash mismatch.';
            RETURN;
        END IF;

        expected_previous := block_record.block_hash;
        expected_index := expected_index + 1;
    END LOOP;

    IF expected_index = 0 THEN
        RETURN QUERY SELECT
            FALSE,
            NULL::BIGINT,
            'Blockchain is empty.';
        RETURN;
    END IF;

    RETURN QUERY SELECT
        TRUE,
        NULL::BIGINT,
        'Blockchain integrity verified.';
END;
$$;

-- Prevent ordinary direct modifications to existing blocks.

CREATE OR REPLACE FUNCTION prevent_block_modification()
RETURNS TRIGGER
LANGUAGE plpgsql
AS $$
BEGIN
    RAISE EXCEPTION
        'Direct block modification is prohibited.';
END;
$$;

CREATE TRIGGER immutable_blocks
BEFORE UPDATE OR DELETE ON blocks
FOR EACH ROW
EXECUTE FUNCTION prevent_block_modification();

-- Create genesis block.

DO $$
BEGIN
    PERFORM add_block(
        '["Genesis Block"]'::JSONB
    );
END;
$$;

-- Add sample blocks.

SELECT add_block(
    '[
        "Alice sends 10 coins to Bob",
        "Bob sends 3 coins to Charlie"
    ]'::JSONB
);

SELECT add_block(
    '[
        "Charlie sends 2 coins to David",
        "David sends 1 coin to Eve"
    ]'::JSONB
);

-- Display blockchain.

SELECT
    block_index,
    created_at,
    transactions,
    previous_hash,
    merkle_root,
    nonce,
    block_hash
FROM blocks
ORDER BY block_index;

-- Verify blockchain.

SELECT * FROM verify_blockchain();

-- Demonstrate Merkle root calculation.

SELECT calculate_merkle_root(
    '["Transaction A", "Transaction B"]'::JSONB
) AS example_merkle_root;

-- Demonstrate hash generation.

SELECT sha256_hex('Blockchain Hash Demonstration')
AS example_sha256;
