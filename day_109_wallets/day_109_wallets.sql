-- Day 109: watch-only wallet inventory.
-- This schema stores public metadata only. It has no private-key or seed column.
CREATE SCHEMA IF NOT EXISTS learning;
SET search_path = learning, public;

CREATE TABLE IF NOT EXISTS watch_only_wallet (
    wallet_id TEXT PRIMARY KEY,
    network TEXT NOT NULL CHECK (network IN ('mainnet', 'testnet', 'regtest')),
    public_key_hex TEXT NOT NULL,
    public_key_fingerprint CHAR(24) NOT NULL,
    can_sign BOOLEAN NOT NULL DEFAULT FALSE CHECK (can_sign = FALSE),
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    CHECK (wallet_id = btrim(wallet_id) AND length(wallet_id) > 0),
    CHECK (public_key_hex ~* '^([0-9a-f]{2}){32,}$')
);

CREATE OR REPLACE FUNCTION learning.public_key_fingerprint(p_public_key_hex TEXT)
RETURNS CHAR(24)
LANGUAGE plpgsql IMMUTABLE STRICT AS $$
DECLARE
    v_bytes BYTEA;
BEGIN
    IF p_public_key_hex !~* '^([0-9a-f]{2}){32,}$' THEN
        RAISE EXCEPTION 'Invalid public-key hexadecimal input';
    END IF;
    v_bytes := decode(p_public_key_hex, 'hex');
    RETURN left(encode(digest(v_bytes, 'sha256'), 'hex'), 24)::CHAR(24);
END;
$$;

-- Store a synthetic public-key fixture. Never insert private-key material.
INSERT INTO watch_only_wallet(
    wallet_id, network, public_key_hex, public_key_fingerprint
)
VALUES (
    'wallet-demo-01', 'testnet',
    '04' || repeat('11', 32),
    learning.public_key_fingerprint('04' || repeat('11', 32))
)
ON CONFLICT (wallet_id) DO NOTHING;

SELECT wallet_id, network, public_key_fingerprint, can_sign
FROM watch_only_wallet
ORDER BY wallet_id;
