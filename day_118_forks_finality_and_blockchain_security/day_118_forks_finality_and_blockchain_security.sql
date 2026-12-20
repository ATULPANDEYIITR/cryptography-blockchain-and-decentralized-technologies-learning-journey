-- Day 118: fork candidates and finality checkpoint.
CREATE SCHEMA IF NOT EXISTS learning;
SET search_path = learning, public;

CREATE TABLE IF NOT EXISTS finality_checkpoint (
    network_id TEXT PRIMARY KEY,
    finalized_height BIGINT NOT NULL CHECK (finalized_height >= 0),
    finalized_block_hash CHAR(64) NOT NULL,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE TABLE IF NOT EXISTS fork_candidate (
    network_id TEXT NOT NULL REFERENCES finality_checkpoint(network_id),
    branch_id TEXT NOT NULL,
    common_ancestor_height BIGINT NOT NULL CHECK (common_ancestor_height >= 0),
    tip_height BIGINT NOT NULL,
    cumulative_work NUMERIC(50,0) NOT NULL CHECK (cumulative_work >= 0),
    PRIMARY KEY (network_id, branch_id),
    CHECK (tip_height >= common_ancestor_height)
);

CREATE OR REPLACE FUNCTION learning.fork_is_finality_compatible(
    p_network_id TEXT, p_branch_id TEXT
) RETURNS BOOLEAN LANGUAGE SQL STABLE AS $$
    SELECT f.common_ancestor_height >= c.finalized_height
    FROM fork_candidate f
    JOIN finality_checkpoint c USING (network_id)
    WHERE f.network_id = p_network_id AND f.branch_id = p_branch_id;
$$;

INSERT INTO finality_checkpoint(network_id, finalized_height, finalized_block_hash)
VALUES ('demo-network',5,repeat('a',64))
ON CONFLICT (network_id) DO UPDATE
SET finalized_height = EXCLUDED.finalized_height,
    finalized_block_hash = EXCLUDED.finalized_block_hash;

INSERT INTO fork_candidate(network_id, branch_id, common_ancestor_height,
                           tip_height, cumulative_work)
VALUES ('demo-network','branch-B',5,9,125),
       ('demo-network','branch-C',4,12,999)
ON CONFLICT (network_id, branch_id) DO UPDATE
SET common_ancestor_height = EXCLUDED.common_ancestor_height,
    tip_height = EXCLUDED.tip_height,
    cumulative_work = EXCLUDED.cumulative_work;

SELECT branch_id, learning.fork_is_finality_compatible('demo-network', branch_id)
       AS finality_compatible
FROM fork_candidate WHERE network_id = 'demo-network';
