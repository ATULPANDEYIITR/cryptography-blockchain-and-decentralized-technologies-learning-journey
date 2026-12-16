# Merkle Trees

## 1. Project overview

A Merkle Tree is a cryptographic data structure that organizes data into a binary hash tree. It allows efficient verification of individual data elements without requiring access to the complete dataset.

Every leaf node represents a data element, while every internal node represents the cryptographic hash of its two child nodes.

The root node, called the Merkle Root, provides a compact cryptographic representation of the entire dataset.

This project implements Merkle Trees independently in six technologies:

1. Python 3
2. JavaScript (Node.js)
3. C++17
4. Java 17
5. PostgreSQL

The implementations provide identical hashing conventions and support Merkle root calculation, inclusion proof generation, and proof verification.

## 2. Problem statement

Traditional data verification often requires comparing complete datasets. This becomes inefficient when datasets contain millions of transactions, records, files, or distributed system events.

Merkle Trees solve this problem by allowing a verifier to establish whether a particular data element belongs to a dataset using a small inclusion proof.

The implementation must:

- Convert input data into cryptographic leaf hashes.
- Construct a binary hash tree.
- Calculate the Merkle Root.
- Generate an inclusion proof for a selected leaf.
- Verify an inclusion proof against a trusted Merkle Root.
- Handle odd numbers of leaves.
- Handle empty datasets.
- Detect modified data and invalid proofs.

## 3. Cryptographic hashing architecture

All five implementations use SHA-256.

Domain separation is applied to distinguish leaf hashes, internal-node hashes, and empty-tree hashes.

### Leaf hashing

Each data element is converted into UTF-8 bytes.

The leaf hash is:

    H(0x00 || UTF8(data))

Here:

- H represents SHA-256.
- 0x00 is the leaf prefix.
- || represents byte concatenation.

### Internal-node hashing

Each internal node combines two child hashes.

    H(0x01 || LeftHash || RightHash)

The 0x01 prefix distinguishes internal nodes from leaf nodes.

### Empty-tree hashing

An empty tree uses:

    H(0x02)

This provides a deterministic root for an empty dataset.

### Odd-numbered nodes

When a tree level contains an odd number of nodes, the final node is duplicated.

For example:

    A  B  C

The first level becomes:

    H(A,B)  H(C,C)

The next level becomes:

    H(H(A,B),H(C,C))

This rule is consistently applied across all implementations.

## 4. Tree construction algorithm

The tree is constructed in bottom-up fashion.

1. Accept the input data elements.
2. Calculate the SHA-256 hash of every leaf.
3. Group adjacent hashes into pairs.
4. Calculate a parent hash for each pair.
5. Duplicate the final hash if a level has an odd number of nodes.
6. Repeat until only one hash remains.
7. Return the final hash as the Merkle Root.

The tree stores its intermediate levels to support efficient inclusion proof generation.

## 5. Inclusion proof generation

An inclusion proof demonstrates that a particular leaf belongs to a Merkle Tree.

For each level, the proof contains:

- The sibling node's SHA-256 hash.
- Whether the sibling is on the left side.

For a tree containing eight leaves, a balanced inclusion proof requires three sibling hashes.

The verifier does not need the original dataset or the complete tree.

It only needs:

- The original leaf data.
- The sibling hashes.
- The sibling positions.
- The trusted Merkle Root.

For an unpaired node, the proof contains the node's own hash as its duplicated sibling.

## 6. Proof verification algorithm

The verification process starts by hashing the supplied leaf.

The verifier then processes each proof element.

If the sibling is on the left:

    CurrentHash = H(0x01 || SiblingHash || CurrentHash)

If the sibling is on the right:

    CurrentHash = H(0x01 || CurrentHash || SiblingHash)

After processing every proof element, the calculated hash is compared with the expected Merkle Root.

Verification succeeds only when both values match.

The implementation also checks hash lengths, hexadecimal encoding, proof structure, and invalid inputs.

## 7. Implementation details

### Python

The Python implementation uses:

- hashlib for SHA-256.
- Dataclasses for proof elements.
- Type annotations.
- Exception handling.
- argparse for command-line arguments.
- JSON output for structured results.

It uses only the Python standard library.

### JavaScript

The JavaScript implementation uses:

- Node.js crypto.
- Buffer for binary operations.
- ES6 classes.
- Strict mode.
- Number safety validation.
- timingSafeEqual for digest comparison.

It requires no external npm dependencies.

### C++17

The C++ implementation uses:

- OpenSSL EVP hashing APIs.
- STL vectors for hash storage.
- RAII-style cleanup of cryptographic contexts.
- Explicit binary hash operations.
- Exception-based error handling.

OpenSSL development libraries are required.

### Java 17

The Java implementation uses:

- MessageDigest.
- StandardCharsets.UTF_8.
- HexFormat.
- Java records.
- ArrayList and List.
- MessageDigest.isEqual for digest comparison.

It requires no external Java dependencies.

### PostgreSQL

The PostgreSQL implementation uses:

- pgcrypto.
- BYTEA for binary hashes.
- TEXT arrays for leaf storage.
- PL/pgSQL for tree construction.
- SQL functions for hashing.
- Table-returning functions for inclusion proofs.

The implementation exposes four principal functions:

- merkle_hash_leaf()
- merkle_hash_node()
- merkle_root()
- merkle_proof()
- merkle_verify()

## 8. Execution instructions

### Python

Save the implementation as merkle_tree.py.

Run:

    python merkle_tree.py "Transaction A" "Transaction B" "Transaction C"

Generate an inclusion proof:

    python merkle_tree.py "Transaction A" "Transaction B" "Transaction C" --proof 1

Run with standard input:

    python merkle_tree.py

Enter one leaf per line and terminate input using Ctrl+Z followed by Enter on Windows, or Ctrl+D on Linux/macOS.

### JavaScript

Save the implementation as merkle_tree.js.

Run:

    node merkle_tree.js "Transaction A" "Transaction B" "Transaction C"

Generate an inclusion proof:

    node merkle_tree.js "Transaction A" "Transaction B" "Transaction C" --proof 1

Requirements:

- Node.js with the built-in crypto module.

### C++17

Save the implementation as merkle_tree.cpp.

Compile using:

    g++ -std=c++17 -O2 merkle_tree.cpp -o merkle_tree -lcrypto

Run:

    ./merkle_tree "Transaction A" "Transaction B" "Transaction C"

Generate an inclusion proof:

    ./merkle_tree "Transaction A" "Transaction B" "Transaction C" --proof 1

On Windows, use a compatible OpenSSL installation and configure its include and library paths.

### Java 17

Save the implementation as MerkleTree.java.

Compile:

    javac MerkleTree.java

Run:

    java MerkleTree "Transaction A" "Transaction B" "Transaction C"

Generate an inclusion proof:

    java MerkleTree "Transaction A" "Transaction B" "Transaction C" --proof 1

### PostgreSQL

Execute the SQL script using pgAdmin or psql.

Example:

    psql -U postgres -d your_database -f merkle_tree.sql

Calculate a Merkle Root:

    SELECT encode(
        merkle_root(
            ARRAY['A', 'B', 'C']
        ),
        'hex'
    );

Generate an inclusion proof:

    SELECT *
    FROM merkle_proof(
        ARRAY['A', 'B', 'C'],
        1
    );

Verify a proof using the returned sibling hashes and directions:

    SELECT merkle_verify(
        'B',
        ARRAY['sibling_hash_1', 'sibling_hash_2'],
        ARRAY[false, true],
        'expected_root'
    );

Replace the example hash values with the actual proof and root values.

## 9. Input validation and security

The implementations include the following protections:

- Reject invalid leaf types.
- Reject null leaf elements.
- Validate leaf indices.
- Validate SHA-256 hash lengths.
- Validate hexadecimal hash encoding.
- Validate proof structure.
- Reject mismatched proof arrays.
- Use UTF-8 encoding consistently.
- Separate leaf and internal-node hashing domains.
- Handle empty datasets.
- Handle odd-sized tree levels.

### Security considerations

A Merkle Tree provides integrity verification, not confidentiality.

It does not encrypt the original data.

A Merkle Root must be obtained from a trusted source. Otherwise, an attacker could replace both the dataset and its root.

The implementation uses SHA-256, which is suitable for general-purpose integrity verification.

Applications handling adversarial data should also enforce appropriate input-size limits, access controls, and trusted root distribution.

Proof verification establishes consistency with a root. It does not independently establish that the original data was authentic or authorized.

## 10. Testing and validation

The following scenarios should be tested:

| Test case | Expected result |
|---|---|
| Empty tree | Deterministic empty root |
| Single leaf | Root equals leaf hash |
| Two leaves | One internal node |
| Three leaves | Correct duplication of final node |
| Four leaves | Balanced tree |
| Five leaves | Correct odd-node handling |
| Valid inclusion proof | Verification succeeds |
| Modified leaf | Verification fails |
| Modified sibling hash | Verification fails |
| Invalid root length | Verification fails |
| Invalid proof index | Error |
| Malformed hexadecimal hash | Verification fails |
| Empty proof for single leaf | Verification succeeds for the matching leaf hash |

All five implementations use the same hashing rules, making their Merkle Roots directly comparable.

A useful cross-language validation procedure is:

1. Execute each implementation with identical input leaves.
2. Record the calculated Merkle Roots.
3. Compare the five hexadecimal values.
4. Generate an inclusion proof in each implementation.
5. Verify each proof against the corresponding root.
6. Modify one input leaf and confirm that verification fails.

## 11. Complexity analysis

Let:

- n = number of leaves.
- h = height of the Merkle Tree.
- h is approximately log2(n).

| Operation | Time complexity | Space complexity |
|---|---|---|
| Leaf hashing | O(n) | O(n) |
| Tree construction | O(n) | O(n) |
| Merkle Root retrieval | O(1) | O(1) |
| Inclusion proof generation | O(log n) | O(log n) |
| Inclusion proof verification | O(log n) | O(1) |

The complete tree construction requires approximately n leaf hashes and n-1 internal-node hashes.

Every SHA-256 operation processes a bounded-size hash input for internal nodes.

The implementation stores intermediate levels to avoid reconstructing the entire tree when generating proofs.

A verifier needs only the leaf and its inclusion proof, rather than the complete dataset.

## 12. Real-world applications

### Blockchain

Blockchain systems use Merkle Trees to represent and verify transactions inside blocks.

### Distributed systems

Distributed databases use Merkle Trees to compare datasets and identify differences between replicas.

### Version control

Content-addressed storage systems can use Merkle structures to identify changes and verify stored objects.

### File integrity

Large files can be divided into chunks and represented using a Merkle Tree to verify individual chunks.

### Peer-to-peer networks

Nodes can verify downloaded data without trusting the source of every individual data block.

### Supply chain systems

Organizations can verify transaction records, shipment events, and document collections using cryptographic commitments.

### Cybersecurity

Merkle Trees support integrity auditing, tamper detection, authenticated data structures, and efficient verification of large datasets.

## 13. Technical limitations

This implementation uses a binary Merkle Tree with duplicate-last handling for odd-sized levels.

Different Merkle Tree standards may use different conventions for:

- Leaf hashing.
- Internal-node hashing.
- Odd-node handling.
- Empty-tree roots.
- Tree ordering.
- Proof representation.

Consequently, Merkle Roots generated by different standards are not necessarily interchangeable.

The implementation is intended as a consistent educational and practical foundation. Production blockchain or distributed-storage integrations must follow the exact protocol-specific Merkle Tree specification.

## 14. Future extensions

Potential improvements include:

- Merkle Patricia Trees.
- Sparse Merkle Trees.
- Merkle Mountain Ranges.
- Multiproofs for multiple leaves.
- Incremental tree updates.
- Merkle proof serialization.
- File-based Merkle Trees.
- Streaming construction for large datasets.
- Parallelized leaf hashing.
- Merkle-based distributed synchronization.
- Integration with blockchain transaction validation.
- Benchmarking across programming languages.

## 15. Project outcome

This project demonstrates how the same cryptographic data structure can be implemented independently across Python, JavaScript, C++17, Java 17, and PostgreSQL.

The implementations share a common SHA-256 hashing convention and provide compatible Merkle Roots and inclusion proofs.

The resulting system demonstrates efficient data integrity verification, cryptographic commitments, and authenticated data structures relevant to blockchain engineering, distributed computing, and cybersecurity.
