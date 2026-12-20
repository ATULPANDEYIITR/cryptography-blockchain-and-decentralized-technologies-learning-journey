# Smart contracts, Web3, decentralized applications and blockchain privacy

## 1. Project overview

A smart contract is program logic executed by blockchain nodes according to a protocol's rules. A decentralized application (DApp) combines a user interface, a wallet, RPC access, and one or more contracts. This project implements a small escrow state machine and models privacy-conscious event data.

The examples model the core concepts in Python, JavaScript, C++17, Java 17, and PostgreSQL. They are deliberately small and do not claim to implement a production protocol or deployable contract.

## 2. Learning objectives

- Explain the role of smart contracts in blockchain applications.
- Describe the basic parts of a Web3 DApp.
- Model a contract as a deterministic state machine.
- Enforce role-based state transitions for an escrow.
- Record events without exposing unnecessary personal information.
- Recognise common smart-contract risks such as reentrancy, access-control mistakes, and unsafe external calls.

## 3. Core concepts

### Smart-contract code executes within a deterministic virtual machine and consumes network resources

Smart-contract code executes within a deterministic virtual machine and consumes network resources.

### A DApp usually includes a front end, wallet connection, RPC provider, and contract interface

A DApp usually includes a front end, wallet connection, RPC provider, and contract interface.

### The contract state machine defines which transitions are permitted and by whom

The contract state machine defines which transitions are permitted and by whom.

### Events make state changes observable to off-chain systems, but event data may be publicly replicated

Events make state changes observable to off-chain systems, but event data may be publicly replicated.

### Public-chain privacy is limited: addresses and transaction metadata can be linkable even when names are absent

Public-chain privacy is limited: addresses and transaction metadata can be linkable even when names are absent.

### Contracts are difficult to change after deployment, so access controls, testing, audits, and upgrade design matter

Contracts are difficult to change after deployment, so access controls, testing, audits, and upgrade design matter.

## 4. Algorithm and workflow

1. Create an escrow with buyer, seller, arbiter, and an integer amount.
2. Allow only the buyer to fund the escrow with the exact amount.
3. After funding, allow the buyer or arbiter to release funds to the seller.
4. Allow only the arbiter to refund the buyer in this simplified dispute model.
5. Reject every transition that does not match the current state and caller role.
6. Append an event containing the state transition and a pseudonymous contract ID.
7. Do not put names, addresses, or other personal data in public events.

## 5. File structure

| File | Purpose |
|---|---|
| `day_119_smart_contracts_web3_decentralized_applications_and_blockchain_privacy.py` | Python implementation and runnable demonstration. |
| `day_119_smart_contracts_web3_decentralized_applications_and_blockchain_privacy.js` | Node.js implementation. |
| `day_119_smart_contracts_web3_decentralized_applications_and_blockchain_privacy.cpp` | C++17 implementation. |
| `day_119_smart_contracts_web3_decentralized_applications_and_blockchain_privacy.java` | Java 17 implementation. |
| `day_119_smart_contracts_web3_decentralized_applications_and_blockchain_privacy.sql` | PostgreSQL schema and validation logic. |

## 6. Execution

```bash
python day_119_smart_contracts_web3_decentralized_applications_and_blockchain_privacy.py
node day_119_smart_contracts_web3_decentralized_applications_and_blockchain_privacy.js
g++ -std=c++17 -O2 day_119_smart_contracts_web3_decentralized_applications_and_blockchain_privacy.cpp -lcrypto -o day_119_lab
./day_119_lab
javac day_119_smart_contracts_web3_decentralized_applications_and_blockchain_privacy.java
java day_119_smart_contracts_web3_decentralized_applications_and_blockchain_privacy
psql -U postgres -d learning_db -f day_119_smart_contracts_web3_decentralized_applications_and_blockchain_privacy.sql
```

The C++ compile command includes OpenSSL for consistency with the other cryptography-oriented days. Run SQL in a dedicated practice database.

## 7. Security considerations and limitations

This is a state-machine simulation, not Solidity or a deployed contract. It does not handle native token transfers, gas, reentrancy, transaction ordering, oracle trust, upgradeability, or chain-specific execution semantics. A production contract should follow checks-effects-interactions, use narrowly scoped permissions, avoid unnecessary personal data, include invariant and fuzz tests, and undergo independent audit.

Never assume that a hash, event, address, or successful function call proves that a complete blockchain protocol is secure. Test the full state transition and failure cases. For a DApp, review both the contract and the off-chain interface, including wallet prompts, RPC selection, data leakage, and user consent.

## 8. Test plan

| Scenario | Expected result |
|---|---|
| Buyer funds exact escrow amount | State becomes FUNDED |
| Seller tries to fund on behalf of buyer | Rejected |
| Unauthorised user attempts release | Rejected |
| Buyer approves release | State becomes RELEASED |
| Arbiter resolves dispute with refund | State becomes REFUNDED |
| Release after final state | Rejected |

## 9. Practical applications

- Escrow and marketplace workflows
- Token and asset lifecycle management
- Decentralized identity and access control
- DApp user-interface design
- On-chain event indexing and privacy review

## 10. Complexity and operations

Branch selection depends on the number of candidate branches and the cost of comparing their scores. State-machine transitions are typically constant-time apart from event persistence and access-control lookups. Real systems must account for storage, indexing, network confirmation, execution cost, reorganisation policy, and privacy risks from public metadata.

## 11. Extension exercises

1. Add automated tests for every allowed and forbidden transition.
2. Persist the model and test concurrent state changes.
3. Introduce event versioning and a privacy review.
4. Add invariant checks and failure injection.
5. Compare the simplified rules with a named blockchain's specification.

## 12. Project outcome

The project develops a practical understanding of smart contracts, web3, decentralized applications and blockchain privacy while keeping the boundary between a teaching example and a production blockchain system explicit.
