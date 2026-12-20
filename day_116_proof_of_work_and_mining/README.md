# Proof of Work and mining

## 1. Project overview

Proof of Work (PoW) is a consensus mechanism in which block producers search for a nonce that makes a block-header hash satisfy a network target. This project implements a small leading-zero-prefix puzzle, verifies a submitted proof, and records the measured number of hash attempts.

The five implementations are educational examples. They are intentionally bounded so they can be executed locally and inspected without operating a real blockchain network.

## 2. Learning objectives

- Explain the role of proof of work in block production.
- Understand the target condition and nonce search.
- Mine a block header with a bounded difficulty setting.
- Verify a solution independently.
- Estimate work using the number of attempts and difficulty target.
- Explain why a toy puzzle is not a secure consensus system.

## 3. Concepts

### A miner varies a nonce and hashes a candidate header

A miner varies a nonce and hashes a candidate header.

### A valid proof satisfies a target threshold defined by the network

A valid proof satisfies a target threshold defined by the network.

### A lower target requires more expected work

A lower target requires more expected work.

### A node can verify a found proof quickly by hashing once and checking the target

A node can verify a found proof quickly by hashing once and checking the target.

### Difficulty adjustment attempts to maintain a desired block interval as total hash rate changes

Difficulty adjustment attempts to maintain a desired block interval as total hash rate changes.

### Hashing cost, block validity, chain selection, and economic incentives are separate parts of a PoW system

Hashing cost, block validity, chain selection, and economic incentives are separate parts of a PoW system.

## 4. Algorithm

1. Define a canonical header string and a maximum nonce.
2. Hash header plus nonce with SHA-256.
3. Compare the digest with the teaching target, represented as a bounded number of leading hexadecimal zeroes.
4. Stop when a valid hash is found or the nonce limit is reached.
5. Return nonce, digest, and attempts.
6. Verify the nonce independently without repeating the search.
7. Reject out-of-range difficulty and malformed proof values.

## 5. Implementation map

| File | Description |
|---|---|
| `day_116_proof_of_work_and_mining.py` | Python implementation and demonstration. |
| `day_116_proof_of_work_and_mining.js` | Node.js implementation using built-in APIs. |
| `day_116_proof_of_work_and_mining.cpp` | C++17 implementation. |
| `day_116_proof_of_work_and_mining.java` | Java 17 implementation. |
| `day_116_proof_of_work_and_mining.sql` | PostgreSQL structures and verification routines. |

## 6. Execution

```bash
python day_116_proof_of_work_and_mining.py
node day_116_proof_of_work_and_mining.js
g++ -std=c++17 -O2 day_116_proof_of_work_and_mining.cpp -lcrypto -o day_116_lab
./day_116_lab
javac day_116_proof_of_work_and_mining.java
java day_116_proof_of_work_and_mining
psql -U postgres -d learning_db -f day_116_proof_of_work_and_mining.sql
```

The C++ file uses OpenSSL for SHA-256. The SQL file should be run in a disposable learning database. The database example for Day 117 explicitly uses non-cryptographic randomness and must not be used for real proposer selection.

## 7. Security considerations

Leading hexadecimal zeroes are a convenient teaching proxy for a numerical target, not a real network difficulty representation. Difficulty is capped to keep execution quick. This sample does not model hash-rate adjustment, miner rewards, pool centralisation, selfish mining, energy use, chain reorganisation, or network consensus. Do not use it for mining or asset creation.

The difference between an educational proof and a production protocol is substantial. Real systems define message formats, validator identities, randomness, slashing evidence, economic incentives, finality, and recovery rules precisely.

## 8. Test plan

| Scenario | Expected result |
|---|---|
| Found nonce and digest | Verifier returns true |
| Nonce changed after mining | Verifier returns false |
| Header changed | Verifier returns false |
| Difficulty outside allowed range | Rejected |
| No solution within bounded search | Mining reports exhaustion |
| Difficulty increased | Expected work rises sharply |

## 9. Applications

- Understanding PoW puzzles
- Verifying block headers
- Hash-rate and difficulty experiments
- Mining-pool education
- Consensus protocol comparison

## 10. Complexity notes

A sequential nonce search has expected work that grows exponentially with the number of required leading zero bits. Validator selection can be implemented in (O(v)) time with a cumulative-weight scan for (v) validators; an indexed selection structure may reduce selection time at the cost of more complex updates. Hash verification is much cheaper than a search for a valid proof.

## 11. Limitations and extension exercises

These files do not implement real mining economics or a full PoS protocol. Extend the labs with deterministic unit tests, benchmark reports, test vectors, and failure simulations. Compare the simplifications with the official specification of one blockchain before attempting implementation work.

## 12. Project outcome

The project explains proof of work and mining and separates the basic algorithm from the additional assumptions, controls, and protocol rules required in a production environment.
