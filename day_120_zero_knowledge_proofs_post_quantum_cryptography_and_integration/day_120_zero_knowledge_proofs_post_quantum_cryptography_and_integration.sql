-- Day 120: tiny Schnorr-style verification and PQC migration inventory.
-- WARNING: the small group is only for algebra demonstrations.
CREATE SCHEMA IF NOT EXISTS learning;
SET search_path = learning, public;

CREATE TABLE IF NOT EXISTS schnorr_demo_proof (
    proof_id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    p NUMERIC(20,0) NOT NULL,
    q NUMERIC(20,0) NOT NULL,
    generator NUMERIC(20,0) NOT NULL,
    public_value NUMERIC(20,0) NOT NULL,
    commitment NUMERIC(20,0) NOT NULL,
    challenge NUMERIC(20,0) NOT NULL,
    response NUMERIC(20,0) NOT NULL
);

CREATE OR REPLACE FUNCTION learning.modular_power(
    p_base NUMERIC, p_exponent INTEGER, p_modulus NUMERIC
) RETURNS NUMERIC LANGUAGE plpgsql IMMUTABLE STRICT AS $$
DECLARE v_base NUMERIC; v_exp INTEGER; v_result NUMERIC := 1;
BEGIN
    IF p_modulus <= 1 OR p_exponent < 0 THEN
        RAISE EXCEPTION 'Invalid modular exponentiation parameters';
    END IF;
    v_base := mod(p_base, p_modulus);
    v_exp := p_exponent;
    WHILE v_exp > 0 LOOP
        IF mod(v_exp, 2) = 1 THEN
            v_result := mod(v_result * v_base, p_modulus);
        END IF;
        v_base := mod(v_base * v_base, p_modulus);
        v_exp := v_exp / 2;
    END LOOP;
    RETURN v_result;
END;
$$;

CREATE OR REPLACE FUNCTION learning.verify_toy_schnorr(p_id BIGINT)
RETURNS BOOLEAN LANGUAGE plpgsql STABLE AS $$
DECLARE r schnorr_demo_proof%ROWTYPE;
BEGIN
    SELECT * INTO r FROM schnorr_demo_proof WHERE proof_id = p_id;
    IF NOT FOUND OR r.p <= 2 OR r.q <= 1 OR r.response < 0
       OR r.response >= r.q OR r.challenge < 0 OR r.challenge >= r.q
       OR r.generator <= 1 OR r.generator >= r.p
       OR r.public_value <= 0 OR r.public_value >= r.p
       OR r.commitment <= 0 OR r.commitment >= r.p THEN
        RETURN FALSE;
    END IF;
    RETURN learning.modular_power(r.generator, r.response::INTEGER, r.p)
       = mod(r.commitment *
             learning.modular_power(r.public_value, r.challenge::INTEGER, r.p), r.p);
END;
$$;

CREATE TABLE IF NOT EXISTS pqc_algorithm_inventory (
    algorithm_id TEXT PRIMARY KEY,
    standard_id TEXT NOT NULL,
    algorithm_role TEXT NOT NULL CHECK (
        algorithm_role IN ('key-encapsulation', 'digital-signature',
                           'hash-based-digital-signature')
    ),
    migration_status TEXT NOT NULL DEFAULT 'identified'
        CHECK (migration_status IN ('identified','testing','deployed','retired')),
    notes TEXT NOT NULL DEFAULT ''
);

INSERT INTO pqc_algorithm_inventory(algorithm_id, standard_id, algorithm_role, notes)
VALUES
 ('ML-KEM','FIPS 203','key-encapsulation',
  'Used for key establishment; not a digital signature.'),
 ('ML-DSA','FIPS 204','digital-signature',
  'Lattice-based digital signature family.'),
 ('SLH-DSA','FIPS 205','hash-based-digital-signature',
  'Stateless hash-based digital signature family.')
ON CONFLICT (algorithm_id) DO UPDATE
SET standard_id = EXCLUDED.standard_id,
    algorithm_role = EXCLUDED.algorithm_role,
    notes = EXCLUDED.notes;

-- Store a valid small-group fixture for the identity g^s = t * y^c (mod p).
-- p=23, q=11, g=2, secret x=7, nonce r=3, challenge c=4,
-- y=2^7 mod 23 = 13, t=2^3 mod 23 = 8, s=(3 + 4*7) mod 11 = 9.
INSERT INTO schnorr_demo_proof(p,q,generator,public_value,commitment,challenge,response)
VALUES (23,11,2,13,8,4,9);

SELECT learning.verify_toy_schnorr(
    (SELECT max(proof_id) FROM schnorr_demo_proof)
) AS toy_proof_valid;

SELECT algorithm_id, standard_id, algorithm_role, migration_status
FROM pqc_algorithm_inventory
ORDER BY standard_id;
