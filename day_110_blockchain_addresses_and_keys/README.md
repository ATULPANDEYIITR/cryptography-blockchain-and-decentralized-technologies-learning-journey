# Blockchain addresses and keys

## 1. Project overview

Addresses are public identifiers used by blockchain applications to refer to destinations or accounts. They are not private keys, and their encoding differs across protocols. This lab implements a Bitcoin-style Base58Check encoding exercise over a supplied 20-byte payload, while keeping key generation and public-key derivation outside scope.

This project provides independent educational examples in Python 3, JavaScript (Node.js), C++17, Java 17, and PostgreSQL. The examples focus on the same learning objective while using language-appropriate standard libraries and database features.

## 2. Learning objectives

- Explain the relationship between private keys, public keys, and addresses.
- Distinguish an address encoding from the cryptographic derivation that precedes it.
- Understand version bytes and checksum bytes.
- Encode and decode a Base58Check-style address.
- Detect invalid characters, malformed payloads, and checksum errors.
- Recognise that address formats are protocol-specific.

## 3. Concepts and architecture

### A private key is secret signing authority

A private key is secret signing authority. A public key can be disclosed to verify signatures.

### An address is a protocol-defined representation, often derived from public-key or script data

An address is a protocol-defined representation, often derived from public-key or script data.

### Base58Check encodes a version prefix, payload, and checksum using a human-friendly alphabet

Base58Check encodes a version prefix, payload, and checksum using a human-friendly alphabet.

### The checksum detects many accidental or malicious alterations but does not authenticate the owner

The checksum detects many accidental or malicious alterations but does not authenticate the owner.

### Some systems use Bech32, account-style hexadecimal addresses, or other formats instead of Base58Check

Some systems use Bech32, account-style hexadecimal addresses, or other formats instead of Base58Check.

### Address formats must not be mixed across networks or protocols

Address formats must not be mixed across networks or protocols.

## 4. Algorithm and workflow

1. Take a version byte and exactly 20 bytes of payload supplied by the caller.
2. Concatenate version and payload.
3. Calculate SHA-256 twice and take the first four bytes as checksum.
4. Append the checksum to the versioned payload.
5. Convert the byte sequence to Base58 while preserving leading zero bytes as leading '1' characters.
6. Decode by reversing the conversion and validating the checksum and payload length.

## 5. Implementation files

| File | Responsibility |
|---|---|
| `day_110_blockchain_addresses_and_keys.py` | Python implementation with explicit validation and a runnable demonstration. |
| `day_110_blockchain_addresses_and_keys.js` | JavaScript implementation using Node.js built-in APIs. |
| `day_110_blockchain_addresses_and_keys.cpp` | C++17 implementation using STL and OpenSSL where hashing is needed. |
| `day_110_blockchain_addresses_and_keys.java` | Java 17 implementation using the standard library. |
| `day_110_blockchain_addresses_and_keys.sql` | PostgreSQL schema, constraints, functions, or queries supporting the topic. |

## 6. How to execute

### Python

```bash
python day_110_blockchain_addresses_and_keys.py
```

### JavaScript

```bash
node day_110_blockchain_addresses_and_keys.js
```

### C++17

```bash
g++ -std=c++17 -O2 day_110_blockchain_addresses_and_keys.cpp -lcrypto -o day_110_lab
./day_110_lab
```

The C++ command links OpenSSL for the SHA-256 examples. If a particular C++ file uses no OpenSSL API, the extra library flag may be removed.

### Java 17

```bash
javac day_110_blockchain_addresses_and_keys.java
java day_110_blockchain_addresses_and_keys
```

### PostgreSQL

```bash
psql -U postgres -d learning_db -f day_110_blockchain_addresses_and_keys.sql
```

Use a disposable learning database. The SQL examples create or use a `learning` schema. Review existing objects before rerunning scripts in a database that contains unrelated work.

## 7. Validation and security

This is a format exercise, not an implementation of Bitcoin's full public-key-to-address derivation and not a universal address standard. The version byte in this example is illustrative. Do not generate or import real private keys with this program. Checksums protect encoding integrity only; they do not prove address ownership or authorise transfers.

All inputs should be treated as untrusted. Validate lengths, ranges, identifiers, references, and state transitions before updating persistent state. Use integer base units for value calculations. Keep secrets out of source control, logs, console output, and database tables unless a reviewed key-management design explicitly requires protected storage.

## 8. Test plan

| Test | Expected result |
|---|---|
| 20-byte payload | Encode and decode round trip succeeds |
| Invalid Base58 character | Rejected |
| Modified final character | Checksum mismatch |
| Wrong payload length | Rejected |
| Leading zero bytes | Preserved by leading '1' characters |

Also run the valid demonstration more than once to identify accidental dependence on mutable global state. Add boundary tests for empty inputs, malformed values, duplicate records, and maximum supported sizes before extending the examples.

## 9. Real-world applications

- Human-readable payment destinations
- Network-specific address validation
- Wallet import/export tools
- Address checksums and typo detection
- Protocol interoperability testing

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

After completing this day, the learner should be able to explain blockchain addresses and keys and implement a small, testable model in multiple programming environments. The focus is on understanding the data model, validation sequence, security boundary, and limitations rather than treating a short demonstration as a production-ready system.
