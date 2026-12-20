# Proof of Stake, staking and validators

## 1. Project overview

Proof of Stake (PoS) systems use protocol-defined stake and validator rules to select or weight block proposers and to impose incentives for correct participation. This exercise models a validator set, minimum stake eligibility, stake-weighted selection, rewards, and a simple slashing event.

The five implementations are educational examples. They are intentionally bounded so they can be executed locally and inspected without operating a real blockchain network.

## 2. Learning objectives

- Explain the role of validators in proof-of-stake systems.
- Distinguish staking from mining.
- Calculate validator eligibility using minimum stake.
- Perform a stake-weighted proposer selection in a simulation.
- Apply a reward and a slashing penalty to validator stake.
- Understand that real staking involves lockups, unbonding, delegation, slashing conditions, and protocol-specific randomness.

## 3. Concepts

### A validator participates in consensus according to the rules of a proof-of-stake protocol

A validator participates in consensus according to the rules of a proof-of-stake protocol.

### Stake may affect eligibility, selection weight, or economic security, depending on the protocol

Stake may affect eligibility, selection weight, or economic security, depending on the protocol.

### Delegation lets a token holder assign voting or validation weight to an operator in some systems

Delegation lets a token holder assign voting or validation weight to an operator in some systems.

### Slashing reduces stake for specified protocol violations, such as provable equivocation in protocols that support it

Slashing reduces stake for specified protocol violations, such as provable equivocation in protocols that support it.

### Unbonding periods and withdrawal queues influence liquidity and security assumptions

Unbonding periods and withdrawal queues influence liquidity and security assumptions.

### A random weighted draw is only one possible simplified selection model; real protocols use carefully specified randomness and anti-bias mechanisms

A random weighted draw is only one possible simplified selection model; real protocols use carefully specified randomness and anti-bias mechanisms.

## 4. Algorithm

1. Create validator records with unique IDs, stake amounts, and active status.
2. Reject negative stake and duplicate validators.
3. Filter to active validators meeting the minimum stake.
4. Sum eligible stake and choose a random integer in the interval [0,total).
5. Walk cumulative stake to select the corresponding validator.
6. Apply a bounded reward or penalty using integer units.
7. Report updated stake and preserve the distinction between simulation and a real protocol.

## 5. Implementation map

| File | Description |
|---|---|
| `day_117_proof_of_stake_staking_and_validators.py` | Python implementation and demonstration. |
| `day_117_proof_of_stake_staking_and_validators.js` | Node.js implementation using built-in APIs. |
| `day_117_proof_of_stake_staking_and_validators.cpp` | C++17 implementation. |
| `day_117_proof_of_stake_staking_and_validators.java` | Java 17 implementation. |
| `day_117_proof_of_stake_staking_and_validators.sql` | PostgreSQL structures and verification routines. |

## 6. Execution

```bash
python day_117_proof_of_stake_staking_and_validators.py
node day_117_proof_of_stake_staking_and_validators.js
g++ -std=c++17 -O2 day_117_proof_of_stake_staking_and_validators.cpp -lcrypto -o day_117_lab
./day_117_lab
javac day_117_proof_of_stake_staking_and_validators.java
java day_117_proof_of_stake_staking_and_validators
psql -U postgres -d learning_db -f day_117_proof_of_stake_staking_and_validators.sql
```

The C++ file uses OpenSSL for SHA-256. The SQL file should be run in a disposable learning database. The database example for Day 117 explicitly uses non-cryptographic randomness and must not be used for real proposer selection.

## 7. Security considerations

The sample weighted draw demonstrates the idea but does not implement any named protocol's randomness beacon, proposer schedule, anti-grinding safeguards, validator signature checks, slashing evidence, delegation, or withdrawal rules. The SQL example uses PostgreSQL random() only for classroom selection; it is not cryptographically secure. Do not use these programs to select real validators or calculate real asset rewards.

The difference between an educational proof and a production protocol is substantial. Real systems define message formats, validator identities, randomness, slashing evidence, economic incentives, finality, and recovery rules precisely.

## 8. Test plan

| Scenario | Expected result |
|---|---|
| Validator meets minimum stake | Eligible |
| Inactive validator | Excluded |
| Stake below minimum | Excluded |
| Duplicate validator ID | Rejected |
| Negative reward or penalty | Rejected |
| Slash applied | Stake decreases without becoming negative |

## 9. Applications

- Validator-set simulations
- Staking reward education
- Slashing and fault modelling
- PoS consensus comparison
- Protocol economics exercises

## 10. Complexity notes

A sequential nonce search has expected work that grows exponentially with the number of required leading zero bits. Validator selection can be implemented in (O(v)) time with a cumulative-weight scan for (v) validators; an indexed selection structure may reduce selection time at the cost of more complex updates. Hash verification is much cheaper than a search for a valid proof.

## 11. Limitations and extension exercises

These files do not implement real mining economics or a full PoS protocol. Extend the labs with deterministic unit tests, benchmark reports, test vectors, and failure simulations. Compare the simplifications with the official specification of one blockchain before attempting implementation work.

## 12. Project outcome

The project explains proof of stake, staking and validators and separates the basic algorithm from the additional assumptions, controls, and protocol rules required in a production environment.
