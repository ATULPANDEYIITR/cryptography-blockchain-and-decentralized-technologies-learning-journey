-- Day 112: block header validation in PostgreSQL.
CREATE SCHEMA IF NOT EXISTS learning;
SET search_path = learning, public;
CREATE EXTENSION IF NOT EXISTS pgcrypto;

CREATE TABLE IF NOT EXISTS validated_block (
    height BIGINT PRIMARY KEY CHECK (height >= 0),
    previous_hash CHAR(64) NOT NULL,
    block_timestamp TIMESTAMPTZ NOT NULL,
    transaction_root CHAR(64) NOT NULL,
    nonce BIGINT NOT NULL CHECK (nonce >= 0),
    block_hash CHAR(64) NOT NULL UNIQUE,
    transaction_count INTEGER NOT NULL CHECK (transaction_count BETWEEN 1 AND 100)
);

CREATE OR REPLACE FUNCTION learning.block_header_hash(
    p_height BIGINT, p_previous_hash TEXT, p_timestamp BIGINT,
    p_root TEXT, p_nonce BIGINT
) RETURNS TEXT LANGUAGE SQL IMMUTABLE STRICT AS $$
    SELECT encode(digest(convert_to(
        p_height::TEXT || '|' || p_previous_hash || '|' || p_timestamp::TEXT
        || '|' || p_root || '|' || p_nonce::TEXT, 'UTF8'), 'sha256'), 'hex');
$$;

CREATE OR REPLACE FUNCTION learning.block_header_is_valid(
    p_height BIGINT, p_previous_hash TEXT, p_timestamp BIGINT,
    p_root TEXT, p_nonce BIGINT, p_claimed_hash TEXT,
    p_parent_height BIGINT, p_parent_hash TEXT, p_parent_timestamp BIGINT,
    p_difficulty INTEGER DEFAULT 1
) RETURNS BOOLEAN LANGUAGE plpgsql IMMUTABLE AS $$
DECLARE v_hash TEXT;
BEGIN
    IF p_height <> p_parent_height + 1
       OR p_previous_hash <> p_parent_hash
       OR p_timestamp <= p_parent_timestamp
       OR p_difficulty < 0 OR p_difficulty > 4 THEN
        RETURN FALSE;
    END IF;
    v_hash := learning.block_header_hash(
        p_height, p_previous_hash, p_timestamp, p_root, p_nonce
    );
    RETURN v_hash = p_claimed_hash
       AND left(v_hash, p_difficulty) = repeat('0', p_difficulty);
END;
$$;

-- Demonstrate deterministic header hashing; the genesis hash is a trusted fixture.
SELECT learning.block_header_hash(
    1, repeat('a', 64), extract(epoch FROM now())::BIGINT,
    repeat('b', 64), 0
) AS candidate_header_hash;
