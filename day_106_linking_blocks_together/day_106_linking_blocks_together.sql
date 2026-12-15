/*
    LINKING BLOCKS TOGETHER
    PostgreSQL 15+

    Implements a singly linked structure using:
    - Unique block identifiers
    - Block values
    - References to subsequent blocks
    - A chain metadata table

    Supports insertion, searching, deletion,
    reversal, traversal, and cycle detection.
*/

BEGIN;

DROP SCHEMA IF EXISTS linked_blocks CASCADE;
CREATE SCHEMA linked_blocks;

SET search_path TO linked_blocks, public;

-- Individual blocks.
CREATE TABLE blocks (
    block_id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    block_value INTEGER NOT NULL,
    next_block_id BIGINT UNIQUE,
    CONSTRAINT fk_next_block
        FOREIGN KEY (next_block_id)
        REFERENCES blocks(block_id)
        ON DELETE RESTRICT,
    CONSTRAINT no_self_reference
        CHECK (next_block_id IS NULL OR next_block_id <> block_id)
);

-- Metadata identifying the beginning of the chain.
CREATE TABLE chain_metadata (
    chain_id INTEGER PRIMARY KEY CHECK (chain_id = 1),
    head_block_id BIGINT REFERENCES blocks(block_id)
        ON DELETE RESTRICT
);

INSERT INTO chain_metadata (chain_id, head_block_id)
VALUES (1, NULL);

-- Append a new block and connect it to the last block.
CREATE OR REPLACE FUNCTION append_block(p_value INTEGER)
RETURNS BIGINT
LANGUAGE plpgsql
AS $$
DECLARE
    v_new_id BIGINT;
    v_tail_id BIGINT;
BEGIN
    IF p_value IS NULL THEN
        RAISE EXCEPTION 'Block value cannot be NULL';
    END IF;

    INSERT INTO blocks (block_value)
    VALUES (p_value)
    RETURNING block_id INTO v_new_id;

    SELECT head_block_id
    INTO v_tail_id
    FROM chain_metadata
    WHERE chain_id = 1
    FOR UPDATE;

    IF v_tail_id IS NULL THEN
        UPDATE chain_metadata
        SET head_block_id = v_new_id
        WHERE chain_id = 1;
    ELSE
        LOOP
            SELECT next_block_id
            INTO v_tail_id
            FROM blocks
            WHERE block_id = v_tail_id
            FOR UPDATE;

            EXIT WHEN v_tail_id IS NULL;

            -- Find the actual tail using a separate cursor.
            EXIT;
        END LOOP;

        WITH RECURSIVE chain AS (
            SELECT block_id, next_block_id
            FROM blocks
            WHERE block_id = (
                SELECT head_block_id
                FROM chain_metadata
                WHERE chain_id = 1
            )

            UNION ALL

            SELECT b.block_id, b.next_block_id
            FROM blocks b
            JOIN chain c ON b.block_id = c.next_block_id
        )
        SELECT block_id
        INTO v_tail_id
        FROM chain
        WHERE next_block_id IS NULL
        LIMIT 1;

        IF v_tail_id IS NULL THEN
            RAISE EXCEPTION 'Unable to locate chain tail';
        END IF;

        UPDATE blocks
        SET next_block_id = v_new_id
        WHERE block_id = v_tail_id;
    END IF;

    RETURN v_new_id;
END;
$$;

-- Search for a value in the chain.
CREATE OR REPLACE FUNCTION search_block(p_value INTEGER)
RETURNS BOOLEAN
LANGUAGE plpgsql
AS $$
DECLARE
    v_found BOOLEAN;
BEGIN
    IF p_value IS NULL THEN
        RAISE EXCEPTION 'Search value cannot be NULL';
    END IF;

    WITH RECURSIVE chain AS (
        SELECT b.block_id, b.block_value, b.next_block_id
        FROM blocks b
        JOIN chain_metadata m
          ON m.head_block_id = b.block_id
        WHERE m.chain_id = 1

        UNION ALL

        SELECT b.block_id, b.block_value, b.next_block_id
        FROM blocks b
        JOIN chain c ON b.block_id = c.next_block_id
    )
    SELECT EXISTS (
        SELECT 1
        FROM chain
        WHERE block_value = p_value
    )
    INTO v_found;

    RETURN v_found;
END;
$$;

-- Delete the first block matching a value.
CREATE OR REPLACE FUNCTION delete_block(p_value INTEGER)
RETURNS BOOLEAN
LANGUAGE plpgsql
AS $$
DECLARE
    v_head BIGINT;
    v_current BIGINT;
    v_previous BIGINT := NULL;
    v_next BIGINT;
    v_value INTEGER;
BEGIN
    IF p_value IS NULL THEN
        RAISE EXCEPTION 'Delete value cannot be NULL';
    END IF;

    SELECT head_block_id
    INTO v_head
    FROM chain_metadata
    WHERE chain_id = 1
    FOR UPDATE;

    v_current := v_head;

    WHILE v_current IS NOT NULL LOOP
        SELECT block_value, next_block_id
        INTO v_value, v_next
        FROM blocks
        WHERE block_id = v_current
        FOR UPDATE;

        IF v_value = p_value THEN
            IF v_previous IS NULL THEN
                UPDATE chain_metadata
                SET head_block_id = v_next
                WHERE chain_id = 1;
            ELSE
                UPDATE blocks
                SET next_block_id = v_next
                WHERE block_id = v_previous;
            END IF;

            UPDATE blocks
            SET next_block_id = NULL
            WHERE block_id = v_current;

            DELETE FROM blocks
            WHERE block_id = v_current;

            RETURN TRUE;
        END IF;

        v_previous := v_current;
        v_current := v_next;
    END LOOP;

    RETURN FALSE;
END;
$$;

-- Reverse all connections in the chain.
CREATE OR REPLACE FUNCTION reverse_chain()
RETURNS VOID
LANGUAGE plpgsql
AS $$
DECLARE
    v_current BIGINT;
    v_previous BIGINT := NULL;
    v_next BIGINT;
BEGIN
    SELECT head_block_id
    INTO v_current
    FROM chain_metadata
    WHERE chain_id = 1
    FOR UPDATE;

    WHILE v_current IS NOT NULL LOOP
        SELECT next_block_id
        INTO v_next
        FROM blocks
        WHERE block_id = v_current
        FOR UPDATE;

        UPDATE blocks
        SET next_block_id = v_previous
        WHERE block_id = v_current;

        v_previous := v_current;
        v_current := v_next;
    END LOOP;

    UPDATE chain_metadata
    SET head_block_id = v_previous
    WHERE chain_id = 1;
END;
$$;

-- Display the linked blocks in traversal order.
CREATE OR REPLACE FUNCTION display_chain()
RETURNS TABLE (
    position BIGINT,
    block_id BIGINT,
    block_value INTEGER,
    next_block_id BIGINT
)
LANGUAGE sql
STABLE
AS $$
    WITH RECURSIVE chain AS (
        SELECT
            1::BIGINT AS position,
            b.block_id,
            b.block_value,
            b.next_block_id,
            ARRAY[b.block_id] AS visited
        FROM blocks b
        JOIN chain_metadata m
          ON m.head_block_id = b.block_id
        WHERE m.chain_id = 1

        UNION ALL

        SELECT
            c.position + 1,
            b.block_id,
            b.block_value,
            b.next_block_id,
            c.visited || b.block_id
        FROM blocks b
        JOIN chain c ON b.block_id = c.next_block_id
        WHERE NOT b.block_id = ANY(c.visited)
    )
    SELECT
        position,
        block_id,
        block_value,
        next_block_id
    FROM chain
    ORDER BY position;
$$;

-- Detect cycles using recursive path tracking.
CREATE OR REPLACE FUNCTION detect_cycle()
RETURNS BOOLEAN
LANGUAGE sql
STABLE
AS $$
    WITH RECURSIVE chain AS (
        SELECT
            b.block_id,
            b.next_block_id,
            ARRAY[b.block_id] AS visited,
            FALSE AS has_cycle
        FROM blocks b
        JOIN chain_metadata m
          ON m.head_block_id = b.block_id
        WHERE m.chain_id = 1

        UNION ALL

        SELECT
            b.block_id,
            b.next_block_id,
            c.visited || b.block_id,
            b.block_id = ANY(c.visited)
        FROM chain c
        JOIN blocks b ON b.block_id = c.next_block_id
        WHERE NOT c.has_cycle
    )
    SELECT COALESCE(bool_or(has_cycle), FALSE)
    FROM chain;
$$;

-- Demonstration: construct the chain.
SELECT append_block(10);
SELECT append_block(20);
SELECT append_block(30);
SELECT append_block(40);

-- Display initial chain.
SELECT * FROM display_chain();

-- Search.
SELECT search_block(30) AS found_30;
SELECT search_block(99) AS found_99;

-- Delete.
SELECT delete_block(20) AS deleted_20;

SELECT * FROM display_chain();

-- Reverse.
SELECT reverse_chain();

SELECT * FROM display_chain();

-- Check for cycles.
SELECT detect_cycle() AS cycle_detected;

-- Verify block count.
SELECT COUNT(*) AS total_blocks
FROM display_chain();

COMMIT;
