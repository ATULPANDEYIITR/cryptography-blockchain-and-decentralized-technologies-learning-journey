-- Day 110: address payload and checksum validation.
-- Base58 string conversion is demonstrated in the language files because
-- arbitrary-precision base conversion is clearer there. This SQL layer checks
-- the versioned 20-byte payload and the four-byte double-SHA256 checksum.
CREATE SCHEMA IF NOT EXISTS learning;
SET search_path = learning, public;
CREATE EXTENSION IF NOT EXISTS pgcrypto;

CREATE TABLE IF NOT EXISTS address_record (
    address_id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    network TEXT NOT NULL CHECK (network IN ('mainnet', 'testnet', 'regtest')),
    version_byte SMALLINT NOT NULL CHECK (version_byte BETWEEN 0 AND 255),
    payload BYTEA NOT NULL CHECK (octet_length(payload) = 20),
    checksum BYTEA NOT NULL CHECK (octet_length(checksum) = 4),
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (network, version_byte, payload)
);

CREATE OR REPLACE FUNCTION learning.address_checksum_valid(
    p_version SMALLINT, p_payload BYTEA, p_checksum BYTEA
) RETURNS BOOLEAN
LANGUAGE SQL IMMUTABLE STRICT AS $$
    SELECT p_version BETWEEN 0 AND 255
       AND octet_length(p_payload) = 20
       AND octet_length(p_checksum) = 4
       AND p_checksum = substring(
           digest(digest(decode(lpad(to_hex(p_version), 2, '0'), 'hex')
                         || p_payload, 'sha256'), 'sha256')
           FROM 1 FOR 4
       );
$$;

INSERT INTO address_record(network, version_byte, payload, checksum)
SELECT 'testnet', 111, decode(repeat('11', 20), 'hex'),
       substring(
           digest(digest(decode('6f', 'hex') || decode(repeat('11', 20), 'hex'),
                         'sha256'), 'sha256') FROM 1 FOR 4
       )
ON CONFLICT DO NOTHING;

SELECT address_id, network, version_byte,
       learning.address_checksum_valid(version_byte, payload, checksum) AS checksum_valid
FROM address_record
ORDER BY address_id;
