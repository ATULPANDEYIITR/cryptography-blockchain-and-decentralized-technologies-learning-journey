-- Day 117: validator stake registry and classroom weighted draw.
-- PostgreSQL random() is NOT cryptographically secure; use only for learning.
CREATE SCHEMA IF NOT EXISTS learning;
SET search_path = learning, public;

CREATE TABLE IF NOT EXISTS validator_registry (
    validator_id TEXT PRIMARY KEY,
    stake_units BIGINT NOT NULL CHECK (stake_units >= 0),
    active BOOLEAN NOT NULL DEFAULT TRUE,
    registered_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE OR REPLACE FUNCTION learning.select_validator(p_minimum_stake BIGINT)
RETURNS TEXT LANGUAGE plpgsql VOLATILE AS $$
DECLARE v_total NUMERIC; v_ticket NUMERIC; v_running NUMERIC := 0;
        v_selected TEXT; r RECORD;
BEGIN
    IF p_minimum_stake <= 0 THEN
        RAISE EXCEPTION 'Minimum stake must be positive';
    END IF;
    SELECT coalesce(sum(stake_units),0) INTO v_total
    FROM validator_registry
    WHERE active AND stake_units >= p_minimum_stake;
    IF v_total <= 0 THEN RAISE EXCEPTION 'No eligible stake'; END IF;

    v_ticket := random() * v_total;
    FOR r IN SELECT validator_id, stake_units FROM validator_registry
             WHERE active AND stake_units >= p_minimum_stake
             ORDER BY validator_id LOOP
        v_running := v_running + r.stake_units;
        IF v_ticket < v_running THEN
            v_selected := r.validator_id;
            EXIT;
        END IF;
    END LOOP;
    RETURN v_selected;
END;
$$;

CREATE OR REPLACE PROCEDURE learning.apply_validator_slash(
    p_validator_id TEXT, p_penalty BIGINT
) LANGUAGE plpgsql AS $$
BEGIN
    IF p_penalty < 0 THEN RAISE EXCEPTION 'Penalty cannot be negative'; END IF;
    UPDATE validator_registry
    SET stake_units = greatest(0, stake_units - p_penalty)
    WHERE validator_id = p_validator_id;
    IF NOT FOUND THEN RAISE EXCEPTION 'Unknown validator'; END IF;
END;
$$;

INSERT INTO validator_registry(validator_id, stake_units, active)
VALUES ('validator-A',60000,true), ('validator-B',30000,true),
       ('validator-C',5000,true), ('validator-D',90000,false)
ON CONFLICT (validator_id) DO NOTHING;

SELECT learning.select_validator(10000) AS illustrative_proposer;
CALL learning.apply_validator_slash('validator-B', 2000);
SELECT validator_id, stake_units, active FROM validator_registry ORDER BY validator_id;
