# Linking Blocks Together

## 1. Project overview

This project demonstrates how individual blocks can be connected to form a singly linked list.

Each block contains two components:

1. Data: The value stored in the block.
2. Link: A reference to the next block in the sequence.

The first block is called the head. The final block points to NULL, indicating the end of the chain.

Example:

10 -> 20 -> 30 -> 40 -> NULL

The implementations demonstrate how linked blocks can be created, connected, modified, searched, reversed, and traversed.

## 2. Problem definition

Implement a linked structure that supports the following operations:

- Append: Add a new block at the end.
- Prepend: Add a new block at the beginning.
- Search: Find a block containing a specified value.
- Delete: Remove the first block matching a specified value.
- Traverse: Visit blocks in sequence.
- Reverse: Reverse the direction of the connections.
- Cycle detection: Determine whether the chain contains a circular reference.
- Clear: Remove all blocks.

All five implementations use the same underlying singly linked list model.

## 3. Architecture

### Block structure

Each block contains:

- An integer value.
- A reference or pointer to the next block.

### Chain structure

The linked structure maintains:

- Head reference.
- Number of blocks.
- Connections between successive blocks.

### Connection example

Initial structure:

Block A -> Block B -> Block C -> NULL

After inserting a new block at the beginning:

Block X -> Block A -> Block B -> Block C -> NULL

After reversing:

Block C -> Block B -> Block A -> Block X -> NULL

## 4. Implementation details

### Python

File: linked_blocks.py

Uses Python classes and dataclasses.

Features:
- Type validation.
- Object references.
- Iterative traversal.
- Floyd's cycle detection algorithm.
- Automatic memory management.

Execution:

    python linked_blocks.py

### JavaScript

File: linked_blocks.js

Uses ES6 classes and object references.

Features:
- Safe integer validation.
- Reference-based connections.
- Iterative operations.
- Exception handling.
- Node.js compatibility.

Execution:

    node linked_blocks.js

### C++17

File: linked_blocks.cpp

Uses modern C++ ownership management.

Features:
- std::unique_ptr for exclusive ownership.
- Move semantics.
- Automatic resource management.
- Iterative reversal.
- Iterative cleanup to avoid recursive destruction of long chains.

Compilation:

    g++ -std=c++17 -Wall -Wextra -pedantic linked_blocks.cpp -o linked_blocks

Execution:

    ./linked_blocks

On Windows:

    .\linked_blocks.exe

### Java 17

File: Main.java

Uses Java classes and object references.

Features:
- Encapsulated block structure.
- Private fields.
- Iterative traversal.
- Collection-based output.
- Exception handling.

Compilation:

    javac Main.java

Execution:

    java Main

### PostgreSQL

File: linked_blocks.sql

Uses relational tables and foreign-key references to represent linked blocks.

Main database objects:

- blocks: Stores individual blocks and their next-block references.
- chain_metadata: Stores the head reference.
- append_block(): Creates and connects a block.
- search_block(): Searches for a value.
- delete_block(): Removes a matching block.
- reverse_chain(): Reverses connections.
- display_chain(): Traverses the chain.
- detect_cycle(): Detects circular references.

Execution:

    psql -U postgres -d your_database -f linked_blocks.sql

The script creates a dedicated schema named linked_blocks.

It uses PostgreSQL identity columns, foreign keys, recursive common table expressions, PL/pgSQL functions, and transactions.

## 5. Example execution

Initial insertion:

    append(10)
    append(20)
    append(30)
    append(40)

Expected chain:

    10 -> 20 -> 30 -> 40 -> NULL

Prepend:

    prepend(5)

Expected chain:

    5 -> 10 -> 20 -> 30 -> 40 -> NULL

Search:

    search(30)

Expected result:

    True

Deletion:

    delete(20)

Expected chain:

    5 -> 10 -> 30 -> 40 -> NULL

Reversal:

    reverse()

Expected chain:

    40 -> 30 -> 10 -> 5 -> NULL

Cycle detection:

    detect_cycle()

Expected result for the demonstration:

    False

## 6. Complexity analysis

Let n represent the number of blocks.

| Operation | Time complexity | Auxiliary space |
|---|---|---|
| Append | O(n) | O(1) |
| Prepend | O(1) | O(1) |
| Search | O(n) | O(1) |
| Delete | O(n) | O(1) |
| Traverse | O(n) | O(n) for collected output |
| Reverse | O(n) | O(1) |
| Cycle detection | O(n) | O(1) |
| Clear | O(n) | O(1) |

The append operation is O(n) because the implementation traverses the chain to locate its final block.

Maintaining a tail reference would make append O(1).

## 7. Validation and error handling

The implementations include the following safeguards:

- Validate block values before insertion.
- Reject invalid search and deletion values.
- Handle empty chains.
- Handle deletion of the head block.
- Handle deletion of the final block.
- Return appropriate results when values are missing.
- Detect circular references before traversal.
- Maintain an accurate block count.
- Release resources safely.

The Python and JavaScript implementations reject invalid numeric types. C++ uses statically typed integer parameters. Java uses statically typed integer fields and parameters.

The SQL implementation uses primary keys, unique references, foreign keys, and constraints to protect the relational structure.

## 8. Performance considerations

A singly linked list is useful when insertion and deletion near a known position are frequent.

Unlike arrays, linked lists do not require shifting subsequent elements after insertion or deletion.

Important considerations:

- Sequential access requires traversal.
- Random access is not supported efficiently.
- Each block requires additional memory for its reference.
- Large chains can increase memory allocation overhead.
- Maintaining a tail pointer improves append performance.
- Maintaining a previous-block reference simplifies deletion.
- Cycle detection prevents infinite traversal.

For production systems, concurrent modifications should be protected with appropriate synchronization.

The SQL implementation should use transactions and suitable locking when multiple database sessions modify the same chain.

## 9. Testing strategy

Recommended test cases:

| Test | Expected result |
|---|---|
| Create an empty chain | Empty structure |
| Insert one block | One connected block |
| Append multiple blocks | Correct sequential connections |
| Prepend a block | New head |
| Search existing value | True |
| Search missing value | False |
| Delete head | Next block becomes head |
| Delete final block | Previous block becomes tail |
| Delete missing value | False |
| Reverse chain | Opposite traversal order |
| Reverse empty chain | Empty structure |
| Reverse one-block chain | Unchanged structure |
| Detect normal chain | False |
| Clear chain | Zero blocks |

## 10. Technical applications

Linked structures are useful in:

- Memory management.
- Operating system scheduling.
- Graph representation.
- File-system structures.
- Undo and redo systems.
- Browser navigation.
- Queue and stack implementations.
- Data processing pipelines.
- Sequential task management.
- Blockchain-inspired data structures.

A singly linked list is not itself a blockchain. A blockchain additionally requires cryptographic hashes, block validation, and mechanisms for maintaining integrity and consensus.

## 11. Learning outcomes

After implementing this project, the learner should understand:

1. How independent blocks are connected through references.
2. How head and tail positions work.
3. How insertion and deletion modify connections.
4. How pointer manipulation works.
5. How linked structures differ from arrays.
6. How to reverse a linked structure efficiently.
7. How Floyd's algorithm detects cycles.
8. How relational references represent linked structures in PostgreSQL.
9. How memory ownership differs across programming languages.
10. How to analyze linked-list operation complexity.

## 12. Conclusion of implementation scope

The five implementations provide independent solutions to the same linked-block problem.

They demonstrate object references, pointers, ownership management, database relationships, traversal algorithms, and structural modification.

The central principle is that blocks become a connected structure through references to their successors rather than through contiguous memory positions.
