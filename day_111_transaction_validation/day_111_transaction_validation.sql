-- Day 111: UTXO state and transaction validation in PostgreSQL.
CREATE SCHEMA IF NOT EXISTS learning;
SET search_path = learning, public;

CREATE TABLE IF NOT EXISTS utxo (
    tx_id TEXT NOT NULL,
    output_index INTEGER NOT NULL CHECK (output_index >= 0),
    owner TEXT NOT NULL CHECK (length(trim(owner)) > 0),
    amount BIGINT NOT NULL CHECK (amount > 0),
    spent BOOLEAN NOT NULL DEFAULT FALSE,
    PRIMARY KEY (tx_id, output_index)
);

CREATE TABLE IF NOT EXISTS transaction_input (
    transaction_id TEXT NOT NULL,
    input_number INTEGER NOT NULL CHECK (input_number >= 0),
    previous_tx_id TEXT NOT NULL,
    previous_output_index INTEGER NOT NULL CHECK (previous_output_index >= 0),
    PRIMARY KEY (transaction_id, input_number),
    UNIQUE (transaction_id, previous_tx_id, previous_output_index)
);

CREATE TABLE IF NOT EXISTS transaction_output (
    transaction_id TEXT NOT NULL,
    output_index INTEGER NOT NULL CHECK (output_index >= 0),
    owner TEXT NOT NULL CHECK (length(trim(owner)) > 0),
    amount BIGINT NOT NULL CHECK (amount > 0),
    PRIMARY KEY (transaction_id, output_index)
);

CREATE OR REPLACE FUNCTION learning.validate_transaction_value(
    p_transaction_id TEXT, p_fee BIGINT
) RETURNS BOOLEAN LANGUAGE plpgsql AS $$
DECLARE
    v_input_count BIGINT;
    v_available_count BIGINT;
    v_total_input NUMERIC;
    v_total_output NUMERIC;
BEGIN
    IF p_transaction_id IS NULL OR p_fee IS NULL OR p_fee < 0 THEN
        RETURN FALSE;
    END IF;

    SELECT count(*), count(u.tx_id), coalesce(sum(u.amount), 0)
    INTO v_input_count, v_available_count, v_total_input
    FROM transaction_input i
    LEFT JOIN utxo u
      ON u.tx_id = i.previous_tx_id
     AND u.output_index = i.previous_output_index
     AND u.spent = FALSE
    WHERE i.transaction_id = p_transaction_id;

    SELECT coalesce(sum(amount), 0)
    INTO v_total_output
    FROM transaction_output
    WHERE transaction_id = p_transaction_id;

    IF v_input_count = 0 OR v_available_count <> v_input_count THEN
        RETURN FALSE;
    END IF;
    IF v_total_output <= 0 OR v_total_input <> v_total_output + p_fee THEN
        RETURN FALSE;
    END IF;
    RETURN TRUE;
END;
$$;

INSERT INTO utxo(tx_id, output_index, owner, amount)
VALUES ('funding-tx', 0, 'Alice', 100000),
       ('funding-tx', 1, 'Alice', 50000)
ON CONFLICT DO NOTHING;
INSERT INTO transaction_input(transaction_id, input_number,
                              previous_tx_id, previous_output_index)
VALUES ('payment-001', 0, 'funding-tx', 0)
ON CONFLICT DO NOTHING;
INSERT INTO transaction_output(transaction_id, output_index, owner, amount)
VALUES ('payment-001', 0, 'Bob', 60000),
       ('payment-001', 1, 'Alice-change', 39000)
ON CONFLICT DO NOTHING;

SELECT learning.validate_transaction_value('payment-001', 1000) AS value_is_conserved;
