-- Day 119: escrow contract state and privacy-conscious event log.
CREATE SCHEMA IF NOT EXISTS learning;
SET search_path = learning, public;

CREATE TABLE IF NOT EXISTS escrow_contract (
    contract_id TEXT PRIMARY KEY,
    buyer_ref TEXT NOT NULL,
    seller_ref TEXT NOT NULL,
    arbiter_ref TEXT NOT NULL,
    amount_units BIGINT NOT NULL CHECK (amount_units > 0),
    state TEXT NOT NULL DEFAULT 'CREATED'
        CHECK (state IN ('CREATED','FUNDED','RELEASED','REFUNDED')),
    CHECK (buyer_ref <> seller_ref AND buyer_ref <> arbiter_ref
           AND seller_ref <> arbiter_ref)
);
CREATE TABLE IF NOT EXISTS escrow_event (
    event_id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    contract_id TEXT NOT NULL REFERENCES escrow_contract(contract_id),
    action TEXT NOT NULL,
    new_state TEXT NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
    -- Deliberately no personal name, email, telephone, or physical address columns.
);

CREATE OR REPLACE FUNCTION learning.escrow_transition(
    p_contract_id TEXT, p_caller_ref TEXT, p_action TEXT, p_amount BIGINT DEFAULT NULL
) RETURNS TEXT LANGUAGE plpgsql AS $$
DECLARE e escrow_contract%ROWTYPE; v_new_state TEXT;
BEGIN
    SELECT * INTO e FROM escrow_contract
    WHERE contract_id = p_contract_id FOR UPDATE;
    IF NOT FOUND THEN RAISE EXCEPTION 'Unknown escrow'; END IF;

    IF p_action = 'FUND' AND e.state = 'CREATED'
       AND p_caller_ref = e.buyer_ref AND p_amount = e.amount_units THEN
        v_new_state := 'FUNDED';
    ELSIF p_action = 'RELEASE' AND e.state = 'FUNDED'
       AND p_caller_ref IN (e.buyer_ref, e.arbiter_ref) THEN
        v_new_state := 'RELEASED';
    ELSIF p_action = 'REFUND' AND e.state = 'FUNDED'
       AND p_caller_ref = e.arbiter_ref THEN
        v_new_state := 'REFUNDED';
    ELSE
        RAISE EXCEPTION 'Transition not permitted for current caller and state';
    END IF;

    UPDATE escrow_contract SET state = v_new_state
    WHERE contract_id = p_contract_id;
    INSERT INTO escrow_event(contract_id, action, new_state)
    VALUES (p_contract_id, p_action, v_new_state);
    RETURN v_new_state;
END;
$$;

INSERT INTO escrow_contract(contract_id,buyer_ref,seller_ref,arbiter_ref,amount_units)
VALUES ('escrow-demo-01','buyer-key','seller-key','arbiter-key',25000)
ON CONFLICT DO NOTHING;

SELECT learning.escrow_transition('escrow-demo-01','buyer-key','FUND',25000);
SELECT learning.escrow_transition('escrow-demo-01','buyer-key','RELEASE',NULL);
SELECT contract_id, state FROM escrow_contract;
SELECT contract_id, action, new_state, created_at FROM escrow_event ORDER BY event_id;
