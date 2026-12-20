-- Day 116: store and verify a teaching proof-of-work result.
CREATE SCHEMA IF NOT EXISTS learning;
SET search_path = learning, public;
CREATE EXTENSION IF NOT EXISTS pgcrypto;

CREATE TABLE IF NOT EXISTS pow_experiment (
    experiment_id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    header_text TEXT NOT NULL CHECK (length(header_text) > 0),
    nonce BIGINT NOT NULL CHECK (nonce >= 0),
    digest CHAR(64) NOT NULL,
    difficulty SMALLINT NOT NULL CHECK (difficulty BETWEEN 0 AND 5),
    attempts BIGINT NOT NULL CHECK (attempts > 0),
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE OR REPLACE FUNCTION learning.verify_pow(
    p_header TEXT, p_nonce BIGINT, p_digest TEXT, p_difficulty INTEGER
) RETURNS BOOLEAN LANGUAGE SQL IMMUTABLE STRICT AS $$
    SELECT p_difficulty BETWEEN 0 AND 5
       AND p_nonce >= 0
       AND encode(digest(convert_to(p_header || '|' || p_nonce::TEXT, 'UTF8'),
                         'sha256'), 'hex') = p_digest
       AND left(p_digest, p_difficulty) = repeat('0', p_difficulty);
$$;

-- Verification is cheap compared with a nonce search.
SELECT learning.verify_pow(
    'teaching-header', 0,
    encode(digest(convert_to('teaching-header|0', 'UTF8'), 'sha256'), 'hex'), 0
) AS zero_difficulty_example;
