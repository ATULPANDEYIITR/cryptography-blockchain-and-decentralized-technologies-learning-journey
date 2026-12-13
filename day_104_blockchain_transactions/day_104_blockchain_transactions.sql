/*
 * BLOCKCHAIN TRANSACTION LEDGER
 * PostgreSQL implementation.
 *
 * Requirements:
 * PostgreSQL 14+
 * pgcrypto extension
 *
 * Amounts use integer minor units.
 * Example: 10000 = 100.00 when using two decimal places.
 *
 * Transaction input:
 * sender, recipient, amount_minor, timestamp_epoch
 */

BEGIN;

CREATE EXTENSION IF NOT EXISTS pgcrypto;

CREATE SCHEMA IF NOT EXISTS blockchain;

SET search_path TO blockchain, public;

-- Initial account balances.
CREATE TABLE IF NOT EXISTS accounts (
    account_id VARCHAR(32) PRIMARY KEY,
    balance_minor BIGINT NOT NULL DEFAULT 0,

    CONSTRAINT valid_account_name
        CHECK (account_id ~ '^[a-zA-Z][a-zA-Z0-9_]{0,31}$'),

    CONSTRAINT nonnegative_balance
        CHECK (balance_minor >= 0)
);

-- Single ledger-head row serializes concurrent transaction commits.
CREATE TABLE IF NOT EXISTS ledger_head (
    id SMALLINT PRIMARY KEY CHECK (id = 1),
    last_transaction_id BIGINT NOT NULL DEFAULT 0,
    last_hash CHAR(64) NOT NULL DEFAULT repeat('0', 64),
    last_timestamp BIGINT NOT NULL DEFAULT 0
);

INSERT INTO ledger_head (
    id,
    last_transaction_id,
    last_hash,
    last_timestamp
)
VALUES (1, 0, repeat('0', 64), 0)
ON CONFLICT (id) DO NOTHING;

-- Append-only transaction records.
CREATE TABLE IF NOT EXISTS transactions (
    transaction_id BIGINT PRIMARY KEY,
    sender VARCHAR(32) NOT NULL REFERENCES accounts(account_id),
    recipient VARCHAR(32) NOT NULL REFERENCES accounts(account_id),
    amount_minor BIGINT NOT NULL,
    timestamp_epoch BIGINT NOT NULL,
    previous_hash CHAR(64) NOT NULL,
    transaction_hash CHAR(64) NOT NULL UNIQUE,

    CONSTRAINT positive_amount
        CHECK (amount_minor > 0),

    CONSTRAINT different_accounts
        CHECK (sender <> recipient),

    CONSTRAINT positive_timestamp
        CHECK (timestamp_epoch > 0)
);

CREATE INDEX IF NOT EXISTS idx_transactions_sender
    ON transactions(sender, transaction_id);

CREATE INDEX IF NOT EXISTS idx_transactions_recipient
    ON transactions(recipient, transaction_id);

CREATE INDEX IF NOT EXISTS idx_transactions_timestamp
    ON transactions(timestamp_epoch);

-- Prevent modification or deletion of committed transactions.
CREATE OR REPLACE FUNCTION blockchain.prevent_transaction_mutation()
RETURNS TRIGGER
LANGUAGE plpgsql
AS $$
BEGIN
    RAISE EXCEPTION
        'Blockchain transactions are append-only.';
END;
$$;

DROP TRIGGER IF EXISTS immutable_transactions ON transactions;

CREATE TRIGGER immutable_transactions
BEFORE UPDATE OR DELETE ON transactions
FOR EACH ROW
EXECUTE FUNCTION blockchain.prevent_transaction_mutation();

-- Create an account safely.
CREATE OR REPLACE FUNCTION blockchain.create_account(
    p_account_id VARCHAR,
    p_initial_balance BIGINT
)
RETURNS VOID
LANGUAGE plpgsql
AS $$
BEGIN
    IF p_account_id IS NULL
       OR p_account_id !~ '^[a-zA-Z][a-zA-Z0-9_]{0,31}$' THEN
        RAISE EXCEPTION 'Invalid account name.';
    END IF;

    IF p_initial_balance IS NULL OR p_initial_balance < 0 THEN
        RAISE EXCEPTION 'Initial balance cannot be negative.';
    END IF;

    INSERT INTO accounts(account_id, balance_minor)
    VALUES (p_account_id, p_initial_balance);
END;
$$;

-- Atomic blockchain transfer.
CREATE OR REPLACE FUNCTION blockchain.submit_transaction(
    p_sender VARCHAR,
    p_recipient VARCHAR,
    p_amount_minor BIGINT,
    p_timestamp_epoch BIGINT
)
RETURNS TABLE (
    result_transaction_id BIGINT,
    result_transaction_hash CHAR(64)
)
LANGUAGE plpgsql
AS $$
DECLARE
    v_sender_balance BIGINT;
    v_recipient_balance BIGINT;

    v_transaction_id BIGINT;
    v_previous_hash CHAR(64);
    v_transaction_hash CHAR(64);
    v_last_timestamp BIGINT;

    v_payload TEXT;
BEGIN
    -- Validate basic input.
    IF p_sender IS NULL
       OR p_sender !~ '^[a-zA-Z][a-zA-Z0-9_]{0,31}$' THEN
        RAISE EXCEPTION 'Invalid sender account.';
    END IF;

    IF p_recipient IS NULL
       OR p_recipient !~ '^[a-zA-Z][a-zA-Z0-9_]{0,31}$' THEN
        RAISE EXCEPTION 'Invalid recipient account.';
    END IF;

    IF p_sender = p_recipient THEN
        RAISE EXCEPTION 'Self-transfers are not permitted.';
    END IF;

    IF p_amount_minor IS NULL OR p_amount_minor <= 0 THEN
        RAISE EXCEPTION 'Amount must be positive.';
    END IF;

    IF p_timestamp_epoch IS NULL OR p_timestamp_epoch <= 0 THEN
        RAISE EXCEPTION 'Invalid timestamp.';
    END IF;

    -- Serialize all transaction submissions.
    SELECT last_transaction_id, last_hash, last_timestamp
    INTO v_transaction_id, v_previous_hash, v_last_timestamp
    FROM ledger_head
    WHERE id = 1
    FOR UPDATE;

    IF NOT FOUND THEN
        RAISE EXCEPTION 'Ledger head is missing.';
    END IF;

    IF p_timestamp_epoch < v_last_timestamp THEN
        RAISE EXCEPTION 'Out-of-order timestamp.';
    END IF;

    -- Lock both account rows in a consistent order.
    PERFORM account_id
    FROM accounts
    WHERE account_id IN (p_sender, p_recipient)
    ORDER BY account_id
    FOR UPDATE;

    SELECT balance_minor
    INTO v_sender_balance
    FROM accounts
    WHERE account_id = p_sender;

    IF NOT FOUND THEN
        RAISE EXCEPTION 'Sender account does not exist.';
    END IF;

    SELECT balance_minor
    INTO v_recipient_balance
    FROM accounts
    WHERE account_id = p_recipient;

    IF NOT FOUND THEN
        RAISE EXCEPTION 'Recipient account does not exist.';
    END IF;

    IF v_sender_balance < p_amount_minor THEN
        RAISE EXCEPTION 'Insufficient funds.';
    END IF;

    IF v_recipient_balance >
       9223372036854775807::BIGINT - p_amount_minor THEN
        RAISE EXCEPTION 'Recipient balance overflow.';
    END IF;

    v_transaction_id := v_transaction_id + 1;

    -- Canonical payload shared by the Python, JavaScript,
    -- C++ and Java implementations.
    v_payload :=
        v_transaction_id::TEXT || '|' ||
        p_sender || '|' ||
        p_recipient || '|' ||
        p_amount_minor::TEXT || '|' ||
        p_timestamp_epoch::TEXT || '|' ||
        v_previous_hash;

    v_transaction_hash :=
        encode(
            digest(convert_to(v_payload, 'UTF8'), 'sha256'),
            'hex'
        );

    -- Update balances.
    UPDATE accounts
    SET balance_minor = balance_minor - p_amount_minor
    WHERE account_id = p_sender;

    UPDATE accounts
    SET balance_minor = balance_minor + p_amount_minor
    WHERE account_id = p_recipient;

    -- Append immutable transaction.
    INSERT INTO transactions (
        transaction_id,
        sender,
        recipient,
        amount_minor,
        timestamp_epoch,
        previous_hash,
        transaction_hash
    )
    VALUES (
        v_transaction_id,
        p_sender,
        p_recipient,
        p_amount_minor,
        p_timestamp_epoch,
        v_previous_hash,
        v_transaction_hash
    );

    -- Advance the ledger head.
    UPDATE ledger_head
    SET last_transaction_id = v_transaction_id,
        last_hash = v_transaction_hash,
        last_timestamp = p_timestamp_epoch
    WHERE id = 1;

    RETURN QUERY
    SELECT v_transaction_id, v_transaction_hash;
END;
$$;

-- Recalculate the entire hash chain and account balances.
CREATE OR REPLACE FUNCTION blockchain.verify_chain()
RETURNS BOOLEAN
LANGUAGE plpgsql
AS $$
DECLARE
    v_tx RECORD;
    v_previous_hash CHAR(64) := repeat('0', 64);
    v_previous_timestamp BIGINT := 0;

    v_expected_hash TEXT;
    v_payload TEXT;

    v_balances JSONB;
    v_expected_balances JSONB;

    v_last_id BIGINT := 0;
    v_head RECORD;
BEGIN
    SELECT jsonb_object_agg(account_id, balance_minor)
    INTO v_balances
    FROM (
        SELECT account_id, balance_minor
        FROM accounts
    ) a;

    -- Reconstruct balances from original opening balances.
    -- Opening balances are retained separately in account_openings.
    SELECT jsonb_object_agg(account_id, initial_balance_minor)
    INTO v_expected_balances
    FROM account_openings;

    IF v_expected_balances IS NULL THEN
        RETURN FALSE;
    END IF;

    FOR v_tx IN
        SELECT *
        FROM transactions
        ORDER BY transaction_id
    LOOP
        IF v_tx.transaction_id <> v_last_id + 1 THEN
            RETURN FALSE;
        END IF;

        IF v_tx.previous_hash <> v_previous_hash THEN
            RETURN FALSE;
        END IF;

        IF v_tx.timestamp_epoch <= 0
           OR v_tx.timestamp_epoch < v_previous_timestamp THEN
            RETURN FALSE;
        END IF;

        IF v_tx.amount_minor <= 0 OR v_tx.sender = v_tx.recipient THEN
            RETURN FALSE;
        END IF;

        IF NOT (v_expected_balances ? v_tx.sender)
           OR NOT (v_expected_balances ? v_tx.recipient) THEN
            RETURN FALSE;
        END IF;

        IF (v_expected_balances ->> v_tx.sender)::BIGINT
           < v_tx.amount_minor THEN
            RETURN FALSE;
        END IF;

        IF (v_expected_balances ->> v_tx.recipient)::NUMERIC
           + v_tx.amount_minor > 9223372036854775807::NUMERIC THEN
            RETURN FALSE;
        END IF;

        v_payload :=
            v_tx.transaction_id::TEXT || '|' ||
            v_tx.sender || '|' ||
            v_tx.recipient || '|' ||
            v_tx.amount_minor::TEXT || '|' ||
            v_tx.timestamp_epoch::TEXT || '|' ||
            v_tx.previous_hash;

        v_expected_hash := encode(
            digest(convert_to(v_payload, 'UTF8'), 'sha256'),
            'hex'
        );

        IF v_expected_hash <> v_tx.transaction_hash THEN
            RETURN FALSE;
        END IF;

        v_expected_balances := jsonb_set(
            v_expected_balances,
            ARRAY[v_tx.sender],
            to_jsonb(
                (v_expected_balances ->> v_tx.sender)::BIGINT
                - v_tx.amount_minor
            )
        );

        v_expected_balances := jsonb_set(
            v_expected_balances,
            ARRAY[v_tx.recipient],
            to_jsonb(
                (v_expected_balances ->> v_tx.recipient)::BIGINT
                + v_tx.amount_minor
            )
        );

        v_previous_hash := v_tx.transaction_hash;
        v_previous_timestamp := v_tx.timestamp_epoch;
        v_last_id := v_tx.transaction_id;
    END LOOP;

    SELECT last_transaction_id, last_hash, last_timestamp
    INTO v_head
    FROM ledger_head
    WHERE id = 1;

    IF NOT FOUND THEN
        RETURN FALSE;
    END IF;

    IF v_head.last_transaction_id <> v_last_id
       OR v_head.last_hash <> v_previous_hash
       OR v_head.last_timestamp <> v_previous_timestamp THEN
        RETURN FALSE;
    END IF;

    -- Compare reconstructed balances with current balances.
    SELECT jsonb_object_agg(account_id, balance_minor)
    INTO v_balances
    FROM accounts;

    RETURN v_balances = v_expected_balances;
END;
$$;

-- Store opening balances for independent ledger reconstruction.
CREATE TABLE IF NOT EXISTS account_openings (
    account_id VARCHAR(32) PRIMARY KEY
        REFERENCES accounts(account_id),
    initial_balance_minor BIGINT NOT NULL
        CHECK (initial_balance_minor >= 0)
);

-- Initialize demonstration accounts.
INSERT INTO accounts(account_id, balance_minor)
VALUES
    ('alice', 100000),
    ('bob', 50000),
    ('carol', 0)
ON CONFLICT (account_id) DO NOTHING;

-- Record opening balances only when the account is first initialized.
INSERT INTO account_openings(account_id, initial_balance_minor)
SELECT account_id, balance_minor
FROM accounts
ON CONFLICT (account_id) DO NOTHING;

COMMIT;

-- Demonstration transfers.
SELECT *
FROM blockchain.submit_transaction(
    'alice',
    'bob',
    10000,
    1765500000
);

SELECT *
FROM blockchain.submit_transaction(
    'bob',
    'carol',
    2500,
    1765500100
);

-- View transactions.
SELECT *
FROM blockchain.transactions
ORDER BY transaction_id;

-- View account balances.
SELECT account_id, balance_minor
FROM blockchain.accounts
ORDER BY account_id;

-- Verify integrity.
SELECT blockchain.verify_chain() AS blockchain_integrity_valid;
