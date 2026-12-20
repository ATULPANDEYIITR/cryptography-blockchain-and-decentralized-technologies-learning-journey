-- Day 114: relational representation of a small hash-linked chain.
CREATE SCHEMA IF NOT EXISTS learning;
SET search_path = learning, public;
CREATE EXTENSION IF NOT EXISTS pgcrypto;

CREATE TABLE IF NOT EXISTS simple_chain_block (
    block_index BIGINT PRIMARY KEY CHECK (block_index >= 0),
    block_timestamp BIGINT NOT NULL,
    previous_hash CHAR(64) NOT NULL,
    nonce BIGINT NOT NULL CHECK (nonce >= 0),
    transactions JSONB NOT NULL CHECK (jsonb_typeof(transactions) = 'array'),
    block_hash CHAR(64) NOT NULL UNIQUE
);

CREATE OR REPLACE FUNCTION learning.simple_block_hash(
    p_index BIGINT, p_timestamp BIGINT, p_previous_hash TEXT,
    p_nonce BIGINT, p_transactions JSONB
) RETURNS TEXT LANGUAGE SQL IMMUTABLE STRICT AS $$
    SELECT encode(digest(convert_to(
        p_index::TEXT || '|' || p_timestamp::TEXT || '|' ||
        p_previous_hash || '|' || p_nonce::TEXT || '|' ||
        p_transactions::TEXT, 'UTF8'), 'sha256'), 'hex');
$$;

CREATE OR REPLACE FUNCTION learning.simple_chain_is_valid()
RETURNS BOOLEAN LANGUAGE plpgsql STABLE AS $$
DECLARE r RECORD; v_previous_hash TEXT := repeat('0', 64);
        v_expected_index BIGINT := 0;
BEGIN
    FOR r IN SELECT * FROM simple_chain_block ORDER BY block_index LOOP
        IF r.block_index <> v_expected_index
           OR r.previous_hash <> v_previous_hash
           OR r.block_hash <> learning.simple_block_hash(
               r.block_index, r.block_timestamp, r.previous_hash,
               r.nonce, r.transactions
           ) THEN
            RETURN FALSE;
        END IF;
        v_previous_hash := r.block_hash;
        v_expected_index := v_expected_index + 1;
    END LOOP;
    RETURN v_expected_index > 0;
END;
$$;

-- A small schema and deterministic integrity check are provided.
SELECT 'Use simple_chain_is_valid() after inserting the genesis and next blocks.'
       AS instruction;
