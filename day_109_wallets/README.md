# Wallets

## 1. Project overview

A blockchain wallet is a user-facing system for managing keys and creating or authorising transactions. The ledger records state; the wallet manages the credentials that allow a user to request state changes. This lab models a watch-only wallet registry and deliberately keeps private-key custody outside the program.

This project provides independent educational examples in Python 3, JavaScript (Node.js), C++17, Java 17, and PostgreSQL. The examples focus on the same learning objective while using language-appropriate standard libraries and database features.

## 2. Learning objectives

- Distinguish a wallet from an account balance stored on a blockchain.
- Explain private keys, public keys, addresses, and signing authority.
- Create a watch-only wallet record from an externally supplied public key.
- Calculate a public-key fingerprint for display and lookup.
- Avoid logging or persisting private-key material in application tables.
- Explain backups, recovery phrases, hardware wallets, and signing devices at a conceptual level.

## 3. Concepts and architecture

### A wallet does not literally contain coins

A wallet does not literally contain coins. It manages keys and interfaces with network state.

### A private key authorises signatures

A private key authorises signatures. Anyone who obtains it may be able to control the associated funds.

### A public key can be shared, while a private key must remain secret

A public key can be shared, while a private key must remain secret.

### A watch-only wallet stores public information and can monitor activity but cannot sign transactions

A watch-only wallet stores public information and can monitor activity but cannot sign transactions.

### A seed phrase is a human-readable backup representation in some wallet designs

A seed phrase is a human-readable backup representation in some wallet designs. It must never be pasted into logs, chat, or ordinary application databases.

### A wallet may derive many keys and addresses, with derivation standards varying by ecosystem

A wallet may derive many keys and addresses, with derivation standards varying by ecosystem.

## 4. Algorithm and workflow

1. Accept a network name and a public key supplied by a trusted external key-generation process.
2. Validate that the public key is hexadecimal and has a plausible non-trivial length.
3. Calculate a SHA-256 fingerprint of the public key for this educational registry.
4. Create a watch-only record containing the address reference, network, and fingerprint.
5. Keep private-key bytes completely out of the schema and output.
6. Reject malformed public keys and duplicate wallet identifiers.

## 5. Implementation files

| File | Responsibility |
|---|---|
| `day_109_wallets.py` | Python implementation with explicit validation and a runnable demonstration. |
| `day_109_wallets.js` | JavaScript implementation using Node.js built-in APIs. |
| `day_109_wallets.cpp` | C++17 implementation using STL and OpenSSL where hashing is needed. |
| `day_109_wallets.java` | Java 17 implementation using the standard library. |
| `day_109_wallets.sql` | PostgreSQL schema, constraints, functions, or queries supporting the topic. |

## 6. How to execute

### Python

```bash
python day_109_wallets.py
```

### JavaScript

```bash
node day_109_wallets.js
```

### C++17

```bash
g++ -std=c++17 -O2 day_109_wallets.cpp -lcrypto -o day_109_lab
./day_109_lab
```

The C++ command links OpenSSL for the SHA-256 examples. If a particular C++ file uses no OpenSSL API, the extra library flag may be removed.

### Java 17

```bash
javac day_109_wallets.java
java day_109_wallets
```

### PostgreSQL

```bash
psql -U postgres -d learning_db -f day_109_wallets.sql
```

Use a disposable learning database. The SQL examples create or use a `learning` schema. Review existing objects before rerunning scripts in a database that contains unrelated work.

## 7. Validation and security

The example does not generate a real blockchain keypair, derive a protocol address, encrypt a seed, or sign a real transaction. Public-key fingerprinting is not address derivation. Production wallets must use protocol-approved key generation, secure entropy, hardened key storage, audited signing libraries, clear transaction previews, recovery procedures, and hardware-backed protection where appropriate. Never reuse the teaching identifier as an actual wallet.

All inputs should be treated as untrusted. Validate lengths, ranges, identifiers, references, and state transitions before updating persistent state. Use integer base units for value calculations. Keep secrets out of source control, logs, console output, and database tables unless a reviewed key-management design explicitly requires protected storage.

## 8. Test plan

| Test | Expected result |
|---|---|
| Valid public key | Watch-only wallet created |
| Malformed hexadecimal | Input rejected |
| Very short public key | Input rejected |
| Duplicate wallet reference | Rejected |
| Attempt to export a private key | No private-key field exists in the model |

Also run the valid demonstration more than once to identify accidental dependence on mutable global state. Add boundary tests for empty inputs, malformed values, duplicate records, and maximum supported sizes before extending the examples.

## 9. Real-world applications

- Watch-only portfolio monitoring
- Hardware-wallet transaction review
- Custodial and non-custodial wallet architecture
- Key inventory and audit records
- Wallet recovery and operational controls

## 10. Complexity and operational considerations

The exact cost depends on input size, cryptographic operations, storage layout, and network activity. Hashing is linear in the number of input bytes. Map or hash-table lookups are expected constant time on average, while sorting and ordered indexing add logarithmic costs. Database constraints provide useful protection but do not replace transaction isolation or application-level protocol validation.

## 11. Limitations

These programs are learning models, not production blockchain clients. They do not replace a protocol specification, audited cryptographic library, node implementation, secure key-management system, or independent security review. Where a simplified rule is used, the code and comments identify it as a teaching assumption.

## 12. Extension exercises

1. Add negative tests for every validation rule.
2. Separate parsing, validation, state mutation, and reporting into distinct functions.
3. Add structured logs that never reveal secrets.
4. Persist state in PostgreSQL and test concurrent updates.
5. Compare the educational model with the rules of one named blockchain protocol.

## 13. Project outcome

After completing this day, the learner should be able to explain wallets and implement a small, testable model in multiple programming environments. The focus is on understanding the data model, validation sequence, security boundary, and limitations rather than treating a short demonstration as a production-ready system.
