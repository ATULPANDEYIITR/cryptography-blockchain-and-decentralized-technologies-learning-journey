-- Blockchain node and peer registry: PostgreSQL 14+
-- Run in a disposable learning database. The functions demonstrate local
-- acceptance rules; this schema is not a full blockchain protocol.

CREATE SCHEMA IF NOT EXISTS learning;
SET search_path = learning, public;

CREATE TABLE IF NOT EXISTS blockchain_node (
    node_id TEXT PRIMARY KEY,
    node_role TEXT NOT NULL DEFAULT 'full',
    registered_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    CHECK (length(trim(node_id)) BETWEEN 1 AND 80),
    CHECK (node_role IN ('full', 'light', 'validator', 'miner', 'archive'))
);

CREATE TABLE IF NOT EXISTS node_peer (
    node_id TEXT NOT NULL REFERENCES blockchain_node(node_id) ON DELETE CASCADE,
    peer_id TEXT NOT NULL REFERENCES blockchain_node(node_id) ON DELETE CASCADE,
    connected_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (node_id, peer_id),
    CHECK (node_id <> peer_id)
);

CREATE TABLE IF NOT EXISTS node_block (
    node_id TEXT NOT NULL REFERENCES blockchain_node(node_id) ON DELETE CASCADE,
    height BIGINT NOT NULL CHECK (height >= 0),
    previous_hash CHAR(64) NOT NULL,
    payload TEXT NOT NULL,
    block_hash CHAR(64) NOT NULL,
    accepted_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (node_id, height),
    UNIQUE (node_id, block_hash)
);

CREATE OR REPLACE FUNCTION learning.block_digest(
    p_height BIGINT, p_previous_hash TEXT, p_payload TEXT
) RETURNS TEXT
LANGUAGE SQL IMMUTABLE STRICT AS $$
    SELECT encode(
        digest(
            convert_to(
                p_height::TEXT || '|' || p_previous_hash || '|' || p_payload,
                'UTF8'
            ),
            'sha256'
        ),
        'hex'
    );
$$;

CREATE OR REPLACE PROCEDURE learning.register_node(
    p_node_id TEXT, p_role TEXT DEFAULT 'full'
) LANGUAGE plpgsql AS $$
BEGIN
    IF p_node_id IS NULL OR length(trim(p_node_id)) = 0 THEN
        RAISE EXCEPTION 'Node identifier cannot be empty';
    END IF;
    INSERT INTO blockchain_node(node_id, node_role)
    VALUES (p_node_id, p_role);
END;
$$;

CREATE OR REPLACE PROCEDURE learning.connect_peers(
    p_first TEXT, p_second TEXT
) LANGUAGE plpgsql AS $$
BEGIN
    IF p_first = p_second THEN
        RAISE EXCEPTION 'A node cannot peer with itself';
    END IF;
    IF NOT EXISTS (SELECT 1 FROM blockchain_node WHERE node_id = p_first)
       OR NOT EXISTS (SELECT 1 FROM blockchain_node WHERE node_id = p_second) THEN
        RAISE EXCEPTION 'Both nodes must be registered';
    END IF;
    INSERT INTO node_peer(node_id, peer_id)
    VALUES (p_first, p_second), (p_second, p_first)
    ON CONFLICT DO NOTHING;
END;
$$;

CREATE OR REPLACE FUNCTION learning.accept_node_block(
    p_node_id TEXT,
    p_height BIGINT,
    p_previous_hash TEXT,
    p_payload TEXT,
    p_claimed_hash TEXT
) RETURNS BOOLEAN
LANGUAGE plpgsql AS $$
DECLARE
    v_tip_height BIGINT;
    v_tip_hash TEXT;
    v_expected TEXT;
BEGIN
    SELECT height, block_hash INTO v_tip_height, v_tip_hash
    FROM node_block WHERE node_id = p_node_id
    ORDER BY height DESC LIMIT 1;

    IF NOT FOUND THEN
        RAISE EXCEPTION 'Install a trusted genesis block first';
    END IF;

    v_expected := learning.block_digest(p_height, p_previous_hash, p_payload);

    IF p_height <> v_tip_height + 1
       OR p_previous_hash <> v_tip_hash
       OR p_claimed_hash <> v_expected THEN
        RETURN FALSE;
    END IF;

    INSERT INTO node_block(node_id, height, previous_hash, payload, block_hash)
    VALUES (p_node_id, p_height, p_previous_hash, p_payload, p_claimed_hash);
    RETURN TRUE;
END;
$$;

-- Demonstration. SHA-256 is used only for integrity linkage in this lab.
INSERT INTO blockchain_node(node_id, node_role)
VALUES ('node-A', 'full'), ('node-B', 'full'), ('node-C', 'light')
ON CONFLICT DO NOTHING;

CALL learning.connect_peers('node-A', 'node-B');
CALL learning.connect_peers('node-A', 'node-C');

-- Install a common genesis record (height zero).
INSERT INTO node_block(node_id, height, previous_hash, payload, block_hash)
SELECT n.node_id, 0, repeat('0', 64), 'genesis',
       learning.block_digest(0, repeat('0', 64), 'genesis')
FROM blockchain_node n
WHERE n.node_id IN ('node-A', 'node-B', 'node-C')
ON CONFLICT DO NOTHING;

-- Build the next candidate using the shared genesis hash.
WITH candidate AS (
    SELECT learning.block_digest(
        1, learning.block_digest(0, repeat('0', 64), 'genesis'),
        'transaction batch 001'
    ) AS candidate_hash
)
SELECT learning.accept_node_block(
    'node-A', 1,
    learning.block_digest(0, repeat('0', 64), 'genesis'),
    'transaction batch 001',
    candidate_hash
) AS node_a_accepted
FROM candidate;
