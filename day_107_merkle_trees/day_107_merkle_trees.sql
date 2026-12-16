-- ============================================================
-- MERKLE TREE IMPLEMENTATION
-- PostgreSQL 14+
-- Requires pgcrypto.
--
-- Hashing convention:
-- Leaf:  SHA256(0x00 || UTF8(data))
-- Node:  SHA256(0x01 || left_hash || right_hash)
-- Empty: SHA256(0x02)
--
-- An unpaired node is duplicated at each level.
-- ============================================================

CREATE EXTENSION IF NOT EXISTS pgcrypto;

-- ------------------------------------------------------------
-- 1. Hash a leaf.
-- ------------------------------------------------------------

CREATE OR REPLACE FUNCTION merkle_hash_leaf(
    p_data TEXT
)
RETURNS BYTEA
LANGUAGE SQL
IMMUTABLE
STRICT
PARALLEL SAFE
AS $$
    SELECT digest(
        decode('00', 'hex') ||
        convert_to(p_data, 'UTF8'),
        'sha256'
    );
$$;


-- ------------------------------------------------------------
-- 2. Hash an internal node.
-- ------------------------------------------------------------

CREATE OR REPLACE FUNCTION merkle_hash_node(
    p_left BYTEA,
    p_right BYTEA
)
RETURNS BYTEA
LANGUAGE plpgsql
IMMUTABLE
STRICT
PARALLEL SAFE
AS $$
BEGIN
    IF octet_length(p_left) <> 32
       OR octet_length(p_right) <> 32 THEN
        RAISE EXCEPTION 'Child hashes must be 32 bytes.';
    END IF;

    RETURN digest(
        decode('01', 'hex') || p_left || p_right,
        'sha256'
    );
END;
$$;


-- ------------------------------------------------------------
-- 3. Generate Merkle root.
-- ------------------------------------------------------------

CREATE OR REPLACE FUNCTION merkle_root(
    p_leaves TEXT[]
)
RETURNS BYTEA
LANGUAGE plpgsql
IMMUTABLE
PARALLEL SAFE
AS $$
DECLARE
    v_level BYTEA[];
    v_next BYTEA[];
    v_count INTEGER;
    v_i INTEGER;
    v_left BYTEA;
    v_right BYTEA;
BEGIN
    IF p_leaves IS NULL THEN
        RAISE EXCEPTION 'Input array cannot be NULL.';
    END IF;

    IF array_ndims(p_leaves) > 1 THEN
        RAISE EXCEPTION 'Only one-dimensional arrays are supported.';
    END IF;

    IF EXISTS (
        SELECT 1
        FROM unnest(p_leaves) AS item
        WHERE item IS NULL
    ) THEN
        RAISE EXCEPTION 'NULL leaves are not allowed.';
    END IF;

    v_count := cardinality(p_leaves);

    IF v_count = 0 THEN
        RETURN digest(decode('02', 'hex'), 'sha256');
    END IF;

    v_level := ARRAY[]::BYTEA[];

    FOR v_i IN 1..v_count LOOP
        v_level := array_append(
            v_level,
            merkle_hash_leaf(p_leaves[v_i])
        );
    END LOOP;

    WHILE cardinality(v_level) > 1 LOOP
        v_next := ARRAY[]::BYTEA[];
        v_count := cardinality(v_level);

        FOR v_i IN 1..v_count BY 2 LOOP
            v_left := v_level[v_i];

            IF v_i + 1 <= v_count THEN
                v_right := v_level[v_i + 1];
            ELSE
                v_right := v_left;
            END IF;

            v_next := array_append(
                v_next,
                merkle_hash_node(v_left, v_right)
            );
        END LOOP;

        v_level := v_next;
    END LOOP;

    RETURN v_level[1];
END;
$$;


-- ------------------------------------------------------------
-- 4. Generate inclusion proof.
--
-- Returns one row per proof level.
-- sibling_is_left indicates sibling position.
-- ------------------------------------------------------------

CREATE OR REPLACE FUNCTION merkle_proof(
    p_leaves TEXT[],
    p_index INTEGER
)
RETURNS TABLE (
    proof_level INTEGER,
    sibling_hash TEXT,
    sibling_is_left BOOLEAN
)
LANGUAGE plpgsql
IMMUTABLE
AS $$
DECLARE
    v_level BYTEA[];
    v_next BYTEA[];
    v_count INTEGER;
    v_position INTEGER;
    v_sibling INTEGER;
    v_i INTEGER;
    v_height INTEGER := 0;
    v_left BYTEA;
    v_right BYTEA;
BEGIN
    IF p_leaves IS NULL OR p_index IS NULL THEN
        RAISE EXCEPTION 'Leaves and index cannot be NULL.';
    END IF;

    IF array_ndims(p_leaves) > 1 THEN
        RAISE EXCEPTION 'Only one-dimensional arrays are supported.';
    END IF;

    IF p_index < 0 OR p_index >= cardinality(p_leaves) THEN
        RAISE EXCEPTION 'Leaf index out of range.';
    END IF;

    IF EXISTS (
        SELECT 1
        FROM unnest(p_leaves) AS item
        WHERE item IS NULL
    ) THEN
        RAISE EXCEPTION 'NULL leaves are not allowed.';
    END IF;

    v_count := cardinality(p_leaves);
    v_level := ARRAY[]::BYTEA[];

    FOR v_i IN 1..v_count LOOP
        v_level := array_append(
            v_level,
            merkle_hash_leaf(p_leaves[v_i])
        );
    END LOOP;

    v_position := p_index;

    WHILE cardinality(v_level) > 1 LOOP
        v_count := cardinality(v_level);
        v_sibling := v_position # 1;

        IF v_sibling >= v_count THEN
            v_sibling := v_position;
        END IF;

        proof_level := v_height;
        sibling_hash := encode(v_level[v_sibling + 1], 'hex');
        sibling_is_left := v_sibling < v_position;

        RETURN NEXT;

        v_next := ARRAY[]::BYTEA[];

        FOR v_i IN 1..v_count BY 2 LOOP
            v_left := v_level[v_i];

            IF v_i + 1 <= v_count THEN
                v_right := v_level[v_i + 1];
            ELSE
                v_right := v_left;
            END IF;

            v_next := array_append(
                v_next,
                merkle_hash_node(v_left, v_right)
            );
        END LOOP;

        v_level := v_next;
        v_position := v_position / 2;
        v_height := v_height + 1;
    END LOOP;

    RETURN;
END;
$$;


-- ------------------------------------------------------------
-- 5. Verify inclusion proof.
--
-- p_siblings: hexadecimal sibling hashes.
-- p_sibling_is_left: corresponding sibling positions.
-- ------------------------------------------------------------

CREATE OR REPLACE FUNCTION merkle_verify(
    p_data TEXT,
    p_siblings TEXT[],
    p_sibling_is_left BOOLEAN[],
    p_expected_root TEXT
)
RETURNS BOOLEAN
LANGUAGE plpgsql
IMMUTABLE
AS $$
DECLARE
    v_current BYTEA;
    v_sibling BYTEA;
    v_expected BYTEA;
    v_count INTEGER;
    v_i INTEGER;
BEGIN
    IF p_data IS NULL
       OR p_siblings IS NULL
       OR p_sibling_is_left IS NULL
       OR p_expected_root IS NULL THEN
        RETURN FALSE;
    END IF;

    IF array_ndims(p_siblings) > 1
       OR array_ndims(p_sibling_is_left) > 1 THEN
        RETURN FALSE;
    END IF;

    IF cardinality(p_siblings) <> cardinality(p_sibling_is_left) THEN
        RETURN FALSE;
    END IF;

    IF p_expected_root !~ '^[0-9a-fA-F]{64}$' THEN
        RETURN FALSE;
    END IF;

    v_count := cardinality(p_siblings);

    v_current := merkle_hash_leaf(p_data);
    v_expected := decode(p_expected_root, 'hex');

    FOR v_i IN 1..v_count LOOP
        IF p_siblings[v_i] IS NULL
           OR p_sibling_is_left[v_i] IS NULL THEN
            RETURN FALSE;
        END IF;

        IF p_siblings[v_i] !~ '^[0-9a-fA-F]{64}$' THEN
            RETURN FALSE;
        END IF;

        v_sibling := decode(p_siblings[v_i], 'hex');

        IF p_sibling_is_left[v_i] THEN
            v_current := merkle_hash_node(
                v_sibling,
                v_current
            );
        ELSE
            v_current := merkle_hash_node(
                v_current,
                v_sibling
            );
        END IF;
    END LOOP;

    RETURN v_current = v_expected;

EXCEPTION
    WHEN OTHERS THEN
        RETURN FALSE;
END;
$$;


-- ------------------------------------------------------------
-- 6. Example execution.
-- ------------------------------------------------------------

DO $$
DECLARE
    v_leaves TEXT[] := ARRAY[
        'Transaction A',
        'Transaction B',
        'Transaction C',
        'Transaction D',
        'Transaction E'
    ];

    v_root BYTEA;
    v_proof TEXT[];
    v_directions BOOLEAN[];
    v_verified BOOLEAN;
BEGIN
    v_root := merkle_root(v_leaves);

    RAISE NOTICE 'Merkle Root: %', encode(v_root, 'hex');

    SELECT
        array_agg(sibling_hash ORDER BY proof_level),
        array_agg(sibling_is_left ORDER BY proof_level)
    INTO
        v_proof,
        v_directions
    FROM merkle_proof(v_leaves, 2);

    v_verified := merkle_verify(
        v_leaves[3],
        COALESCE(v_proof, ARRAY[]::TEXT[]),
        COALESCE(v_directions, ARRAY[]::BOOLEAN[]),
        encode(v_root, 'hex')
    );

    RAISE NOTICE 'Proof verified: %', v_verified;

    IF NOT v_verified THEN
        RAISE EXCEPTION 'Merkle proof verification failed.';
    END IF;
END;
$$;


-- ------------------------------------------------------------
-- 7. Additional test queries.
-- ------------------------------------------------------------

SELECT encode(
    merkle_root(
        ARRAY['Transaction A', 'Transaction B', 'Transaction C']
    ),
    'hex'
) AS merkle_root;

SELECT encode(
    merkle_root(ARRAY[]::TEXT[]),
    'hex'
) AS empty_tree_root;

SELECT merkle_verify(
    'Transaction A',
    ARRAY[]::TEXT[],
    ARRAY[]::BOOLEAN[],
    encode(merkle_hash_leaf('Transaction A'), 'hex')
) AS single_leaf_verification;
