-- Day 113: P2P peer graph and message receipt deduplication.
CREATE SCHEMA IF NOT EXISTS learning;
SET search_path = learning, public;
CREATE EXTENSION IF NOT EXISTS pgcrypto;

CREATE TABLE IF NOT EXISTS p2p_node (
    node_id TEXT PRIMARY KEY CHECK (length(trim(node_id)) BETWEEN 1 AND 80)
);
CREATE TABLE IF NOT EXISTS p2p_peer (
    node_id TEXT NOT NULL REFERENCES p2p_node(node_id) ON DELETE CASCADE,
    peer_id TEXT NOT NULL REFERENCES p2p_node(node_id) ON DELETE CASCADE,
    PRIMARY KEY (node_id, peer_id),
    CHECK (node_id <> peer_id)
);
CREATE TABLE IF NOT EXISTS p2p_message_receipt (
    node_id TEXT NOT NULL REFERENCES p2p_node(node_id) ON DELETE CASCADE,
    message_id CHAR(64) NOT NULL,
    received_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (node_id, message_id)
);

CREATE OR REPLACE FUNCTION learning.record_p2p_message(
    p_node_id TEXT, p_message_id TEXT
) RETURNS BOOLEAN LANGUAGE plpgsql AS $$
DECLARE v_inserted INTEGER;
BEGIN
    IF p_message_id !~ '^[0-9a-f]{64}$' THEN RETURN FALSE; END IF;
    INSERT INTO p2p_message_receipt(node_id, message_id)
    VALUES (p_node_id, p_message_id)
    ON CONFLICT DO NOTHING;
    GET DIAGNOSTICS v_inserted = ROW_COUNT;
    RETURN v_inserted = 1;
END;
$$;

INSERT INTO p2p_node(node_id) VALUES ('peer-A'), ('peer-B'), ('peer-C')
ON CONFLICT DO NOTHING;
INSERT INTO p2p_peer(node_id, peer_id)
VALUES ('peer-A','peer-B'), ('peer-B','peer-A'),
       ('peer-B','peer-C'), ('peer-C','peer-B')
ON CONFLICT DO NOTHING;

SELECT learning.record_p2p_message(
    'peer-A', encode(digest('new-block:height-42', 'sha256'), 'hex')
) AS first_receipt;
SELECT learning.record_p2p_message(
    'peer-A', encode(digest('new-block:height-42', 'sha256'), 'hex')
) AS duplicate_receipt_accepted;
