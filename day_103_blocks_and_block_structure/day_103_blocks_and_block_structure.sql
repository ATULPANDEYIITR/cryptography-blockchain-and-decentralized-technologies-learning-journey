-- PostgreSQL implementation of a hash-linked blockchain.
-- Requires PostgreSQL and the pgcrypto extension.

CREATE EXTENSION IF NOT EXISTS pgcrypto;

DROP SCHEMA IF EXISTS blockchain_demo CASCADE;

CREATE SCHEMA blockchain_demo;

SET search_path TO blockchain_demo, public;

-- Store the complete structure of each block.

CREATE TABLE blocks (
    block_index BIGINT PRIMARY KEY,
    created_at TIMESTAMPTZ NOT NULL,
    block_data JSONB NOT NULL,
    previous_hash TEXT NOT NULL,
    nonce BIGINT NOT NULL DEFAULT 0,
    block_hash TEXT NOT NULL,

    CONSTRAINT valid_block_index
        CHECK (block_index >= 0),

    CONSTRAINT valid_nonce
        CHECK (nonce >= 0),

    CONSTRAINT valid_hash_format
        CHECK (block_hash ~ '^[0-9a-f]{64}$'),

    CONSTRAINT valid_previous_hash
        CHECK (
            previous_hash = '0'
            OR previous_hash ~ '^[0-9a-f]{64}$'
        )
);

-- Generate a deterministic SHA-256 hash.
-- The JSONB representation is serialized consistently.

CREATE OR REPLACE FUNCTION calculate_block_hash(
    p_index BIGINT,
    p_timestamp TIMESTAMPTZ,
    p_data JSONB,
    p_previous_hash TEXT,
    p_nonce BIGINT
)
RETURNS TEXT
LANGUAGE SQL
IMMUTABLE
STRICT
AS $$
    SELECT encode(
        digest(
            convert_to(
                jsonb_build_object(
                    'index', p_index,
                    'timestamp', p_timestamp,
                    'data', p_data,
                    'previous_hash', p_previous_hash,
                    'nonce', p_nonce
                )::TEXT,
                'UTF8'
            ),
            'sha256'
        ),
        'hex'
    );
$$;

-- Mining procedure using a configurable difficulty.

CREATE OR REPLACE FUNCTION mine_block(
    p_index BIGINT,
    p_timestamp TIMESTAMPTZ,
    p_data JSONB,
    p_previous_hash TEXT,
    p_difficulty INTEGER
)
RETURNS TABLE (
    mined_nonce BIGINT,
    mined_hash TEXT
)
LANGUAGE plpgsql
AS $$
DECLARE
    v_nonce BIGINT := 0;
    v_hash TEXT;
    v_target TEXT;
BEGIN
    IF p_index < 0 THEN
        RAISE EXCEPTION 'Invalid block index';
    END IF;

    IF p_data IS NULL THEN
        RAISE EXCEPTION 'Block data cannot be NULL';
    END IF;

    IF p_difficulty < 1 OR p_difficulty > 5 THEN
        RAISE EXCEPTION 'Difficulty must be between 1 and 5';
    END IF;

    IF p_previous_hash IS NULL OR
       NOT (
           p_previous_hash = '0'
           OR p_previous_hash ~ '^[0-9a-f]{64}$'
       ) THEN
        RAISE EXCEPTION 'Invalid previous hash';
    END IF;

    v_target := repeat('0', p_difficulty);

    LOOP
        v_hash := calculate_block_hash(
            p_index,
            p_timestamp,
            p_data,
            p_previous_hash,
            v_nonce
        );

        IF left(v_hash, p_difficulty) = v_target THEN
            EXIT;
        END IF;

        IF v_nonce = 9223372036854775807 THEN
            RAISE EXCEPTION 'Nonce limit reached';
        END IF;

        v_nonce := v_nonce + 1;
    END LOOP;

    mined_nonce := v_nonce;
    mined_hash := v_hash;

    RETURN NEXT;
END;
$$;

-- Validate the complete chain.

CREATE OR REPLACE FUNCTION validate_blockchain(
    p_difficulty INTEGER
)
RETURNS BOOLEAN
LANGUAGE plpgsql
AS $$
DECLARE
    v_block RECORD;
    v_expected_index BIGINT := 0;
    v_previous_hash TEXT := '0';
    v_previous_timestamp TIMESTAMPTZ;
    v_target TEXT;
    v_calculated_hash TEXT;
BEGIN
    IF p_difficulty < 1 OR p_difficulty > 5 THEN
        RAISE EXCEPTION 'Invalid difficulty';
    END IF;

    v_target := repeat('0', p_difficulty);

    FOR v_block IN
        SELECT *
        FROM blocks
        ORDER BY block_index
    LOOP
        IF v_block.block_index <> v_expected_index THEN
            RETURN FALSE;
        END IF;

        IF v_block.previous_hash <> v_previous_hash THEN
            RETURN FALSE;
        END IF;

        IF v_previous_timestamp IS NOT NULL AND
           v_block.created_at < v_previous_timestamp THEN
            RETURN FALSE;
        END IF;

        v_calculated_hash := calculate_block_hash(
            v_block.block_index,
            v_block.created_at,
            v_block.block_data,
            v_block.previous_hash,
            v_block.nonce
        );

        IF v_block.block_hash <> v_calculated_hash THEN
            RETURN FALSE;
        END IF;

        IF left(v_block.block_hash, p_difficulty) <> v_target THEN
            RETURN FALSE;
        END IF;

        v_previous_hash := v_block.block_hash;
        v_previous_timestamp := v_block.created_at;
        v_expected_index := v_expected_index + 1;
    END LOOP;

    -- A valid blockchain must contain its genesis block.
    RETURN v_expected_index > 0;
END;
$$;

-- Append a block after validating the existing chain.

CREATE OR REPLACE FUNCTION append_block(
    p_data JSONB,
    p_difficulty INTEGER
)
RETURNS TABLE (
    inserted_index BIGINT,
    inserted_hash TEXT
)
LANGUAGE plpgsql
AS $$
DECLARE
    v_index BIGINT;
    v_previous_hash TEXT;
    v_timestamp TIMESTAMPTZ;
    v_nonce BIGINT;
    v_hash TEXT;
BEGIN
    IF p_data IS NULL THEN
        RAISE EXCEPTION 'Block data is required';
    END IF;

    IF p_difficulty < 1 OR p_difficulty > 5 THEN
        RAISE EXCEPTION 'Difficulty must be between 1 and 5';
    END IF;

    -- Serialize concurrent block additions.
    LOCK TABLE blocks IN EXCLUSIVE MODE;

    IF EXISTS (SELECT 1 FROM blocks) THEN
        IF NOT validate_blockchain(p_difficulty) THEN
            RAISE EXCEPTION 'Existing blockchain is invalid';
        END IF;

        SELECT
            block_index + 1,
            block_hash,
            created_at
        INTO
            v_index,
            v_previous_hash,
            v_timestamp
        FROM blocks
        ORDER BY block_index DESC
        LIMIT 1;
    ELSE
        v_index := 0;
        v_previous_hash := '0';
        v_timestamp := clock_timestamp();
    END IF;

    v_timestamp := GREATEST(clock_timestamp(), v_timestamp);

    SELECT
        m.mined_nonce,
        m.mined_hash
    INTO
        v_nonce,
        v_hash
    FROM mine_block(
        v_index,
        v_timestamp,
        p_data,
        v_previous_hash,
        p_difficulty
    ) AS m;

    INSERT INTO blocks (
        block_index,
        created_at,
        block_data,
        previous_hash,
        nonce,
        block_hash
    )
    VALUES (
        v_index,
        v_timestamp,
        p_data,
        v_previous_hash,
        v_nonce,
        v_hash
    );

    inserted_index := v_index;
    inserted_hash := v_hash;

    RETURN NEXT;
END;
$$;

-- Create a demonstration blockchain.

SELECT * FROM append_block(
    '{"message": "Genesis Block"}'::JSONB,
    3
);

SELECT * FROM append_block(
    '{"sender": "Alice", "receiver": "Bob", "amount": 100}'::JSONB,
    3
);

SELECT * FROM append_block(
    '{"sender": "Bob", "receiver": "Charlie", "amount": 40}'::JSONB,
    3
);

SELECT * FROM append_block(
    '{"sender": "Charlie", "receiver": "David", "amount": 15}'::JSONB,
    3
);

-- Display the blockchain.

SELECT
    block_index,
    created_at,
    block_data,
    previous_hash,
    nonce,
    block_hash
FROM blocks
ORDER BY block_index;

-- Validate the complete chain.

SELECT validate_blockchain(3) AS blockchain_valid;

-- Demonstrate detection of unauthorized modification.

UPDATE blocks
SET block_data = '{"sender": "Alice", "receiver": "Bob", "amount": 9999}'::JSONB
WHERE block_index = 1;

SELECT validate_blockchain(3) AS valid_after_tampering;

-- Restore the demonstration database state by removing the modified chain.

DELETE FROM blocks;
