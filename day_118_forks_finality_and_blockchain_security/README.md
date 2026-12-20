# Forks, finality and blockchain security

## 1. Project overview

A fork occurs when competing branches represent different histories from a shared ancestor. Fork-choice rules help nodes select a preferred branch, while finality rules define when a block is considered irreversible under protocol assumptions. This project models branch selection using cumulative work and a finalised checkpoint.

The examples model the core concepts in Python, JavaScript, C++17, Java 17, and PostgreSQL. They are deliberately small and do not claim to implement a production protocol or deployable contract.

## 2. Learning objectives

- Explain why temporary forks can occur.
- Distinguish chain height from cumulative work.
- Apply a simple fork-choice comparison.
- Represent a finality checkpoint.
- Reject a branch that conflicts with a finalised block.
- Identify common blockchain security risks and the limits of a simplified fork-choice model.

## 3. Core concepts

### A fork is a divergence from a shared chain ancestor

A fork is a divergence from a shared chain ancestor.

### Temporary forks can result from propagation delays or competing valid blocks

Temporary forks can result from propagation delays or competing valid blocks.

### Longest-chain rules are not universal; some systems compare cumulative work or use other fork-choice scores

Longest-chain rules are not universal; some systems compare cumulative work or use other fork-choice scores.

### Finality is a protocol guarantee that certain history should not be reverted under the stated assumptions

Finality is a protocol guarantee that certain history should not be reverted under the stated assumptions.

### A reorganisation replaces a node's current suffix with a competing branch

A reorganisation replaces a node's current suffix with a competing branch.

### Security depends on consensus assumptions, client software, validator/miner behaviour, key custody, network health, and upgrade processes

Security depends on consensus assumptions, client software, validator/miner behaviour, key custody, network health, and upgrade processes.

## 4. Algorithm and workflow

1. Record the currently selected branch and its cumulative work.
2. Record each candidate's common-ancestor height and cumulative work.
3. Reject any candidate whose common ancestor is below the finalised checkpoint.
4. Compare eligible candidate scores using the configured fork-choice rule.
5. Switch only when the candidate is preferred and does not violate finality.
6. Calculate the reorganisation depth from the old tip to the common ancestor.
7. Record the choice and the reason for rejecting any conflicting branch.

## 5. File structure

| File | Purpose |
|---|---|
| `day_118_forks_finality_and_blockchain_security.py` | Python implementation and runnable demonstration. |
| `day_118_forks_finality_and_blockchain_security.js` | Node.js implementation. |
| `day_118_forks_finality_and_blockchain_security.cpp` | C++17 implementation. |
| `day_118_forks_finality_and_blockchain_security.java` | Java 17 implementation. |
| `day_118_forks_finality_and_blockchain_security.sql` | PostgreSQL schema and validation logic. |

## 6. Execution

```bash
python day_118_forks_finality_and_blockchain_security.py
node day_118_forks_finality_and_blockchain_security.js
g++ -std=c++17 -O2 day_118_forks_finality_and_blockchain_security.cpp -lcrypto -o day_118_lab
./day_118_lab
javac day_118_forks_finality_and_blockchain_security.java
java day_118_forks_finality_and_blockchain_security
psql -U postgres -d learning_db -f day_118_forks_finality_and_blockchain_security.sql
```

The C++ compile command includes OpenSSL for consistency with the other cryptography-oriented days. Run SQL in a dedicated practice database.

## 7. Security considerations and limitations

This project uses a teaching fork-choice rule based on cumulative work and a single checkpoint. Proof-of-stake protocols and other consensus systems can use different fork-choice and finality mechanisms. A finality checkpoint is only meaningful when it is produced and verified by the real protocol. The example does not model 51% attacks, selfish mining, validator equivocation, client bugs, bridge risk, key compromise, censorship, or social recovery.

Never assume that a hash, event, address, or successful function call proves that a complete blockchain protocol is secure. Test the full state transition and failure cases. For a DApp, review both the contract and the off-chain interface, including wallet prompts, RPC selection, data leakage, and user consent.

## 8. Test plan

| Scenario | Expected result |
|---|---|
| Candidate branches after finality checkpoint | Eligible for scoring |
| Candidate forks below finalised height | Rejected |
| Higher cumulative work above checkpoint | Selected by this toy rule |
| Equal work | Deterministic tie rule or no switch |
| Invalid negative work score | Rejected |
| Deep reorganisation request | Blocked if it crosses finality |

## 9. Practical applications

- Understanding chain reorganisations
- Finality monitoring
- Consensus security reviews
- Blockchain incident analysis
- Fork-choice testing

## 10. Complexity and operations

Branch selection depends on the number of candidate branches and the cost of comparing their scores. State-machine transitions are typically constant-time apart from event persistence and access-control lookups. Real systems must account for storage, indexing, network confirmation, execution cost, reorganisation policy, and privacy risks from public metadata.

## 11. Extension exercises

1. Add automated tests for every allowed and forbidden transition.
2. Persist the model and test concurrent state changes.
3. Introduce event versioning and a privacy review.
4. Add invariant checks and failure injection.
5. Compare the simplified rules with a named blockchain's specification.

## 12. Project outcome

The project develops a practical understanding of forks, finality and blockchain security while keeping the boundary between a teaching example and a production blockchain system explicit.
