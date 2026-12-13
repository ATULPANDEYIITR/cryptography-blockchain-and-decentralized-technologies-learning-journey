"use strict";

/**
 * Blockchain Hash Demonstration
 * Node.js 18+
 *
 * Features:
 * - SHA-256 hashing
 * - Deterministic serialization
 * - Merkle tree calculation
 * - Block chaining
 * - Blockchain validation
 * - Tampering detection
 */

const crypto = require("node:crypto");

const GENESIS_PREVIOUS_HASH = "0".repeat(64);
const MAX_TRANSACTIONS = 1000;

function sha256(data) {
    return crypto
        .createHash("sha256")
        .update(data)
        .digest("hex");
}

function canonicalize(value) {
    if (
        value === null ||
        typeof value === "string" ||
        typeof value === "boolean"
    ) {
        return JSON.stringify(value);
    }

    if (typeof value === "number") {
        if (!Number.isFinite(value)) {
            throw new TypeError("Non-finite numbers are not allowed.");
        }
        return JSON.stringify(value);
    }

    if (Array.isArray(value)) {
        return `[${value.map(canonicalize).join(",")}]`;
    }

    if (typeof value === "object") {
        const keys = Object.keys(value).sort();

        return `{${keys.map(key =>
            `${JSON.stringify(key)}:${canonicalize(value[key])}`
        ).join(",")}}`;
    }

    throw new TypeError("Unsupported JSON value.");
}

function merkleRoot(transactions) {
    if (!Array.isArray(transactions)) {
        throw new TypeError("Transactions must be an array.");
    }

    if (transactions.length === 0) {
        return sha256("");
    }

    let level = transactions.map(transaction => {
        return sha256(Buffer.from(transaction, "utf8"));
    });

    while (level.length > 1) {
        if (level.length % 2 !== 0) {
            level.push(level[level.length - 1]);
        }

        const nextLevel = [];

        for (let i = 0; i < level.length; i += 2) {
            const combined = Buffer.concat([
                Buffer.from(level[i], "hex"),
                Buffer.from(level[i + 1], "hex")
            ]);

            nextLevel.push(sha256(combined));
        }

        level = nextLevel;
    }

    return level[0];
}

class Block {
    constructor(index, transactions, previousHash) {
        this.index = index;
        this.timestamp = Date.now();
        this.transactions = [...transactions];
        this.previousHash = previousHash;
        this.merkleRoot = merkleRoot(this.transactions);
        this.nonce = 0;
    }

    calculateHash() {
        const payload = {
            index: this.index,
            timestamp: this.timestamp,
            transactions: this.transactions,
            previousHash: this.previousHash,
            merkleRoot: this.merkleRoot,
            nonce: this.nonce
        };

        return sha256(Buffer.from(canonicalize(payload), "utf8"));
    }
}

class Blockchain {
    constructor() {
        this.chain = [];
        this.hashes = [];
        this.createGenesisBlock();
    }

    createGenesisBlock() {
        const genesis = new Block(
            0,
            ["Genesis Block"],
            GENESIS_PREVIOUS_HASH
        );

        this.chain.push(genesis);
        this.hashes.push(genesis.calculateHash());
    }

    addBlock(transactions) {
        if (!Array.isArray(transactions) || transactions.length === 0) {
            throw new TypeError(
                "Transactions must be a non-empty array."
            );
        }

        if (transactions.length > MAX_TRANSACTIONS) {
            throw new RangeError("Transaction limit exceeded.");
        }

        for (const transaction of transactions) {
            if (
                typeof transaction !== "string" ||
                transaction.trim().length === 0
            ) {
                throw new TypeError(
                    "Every transaction must be a non-empty string."
                );
            }
        }

        const block = new Block(
            this.chain.length,
            transactions,
            this.hashes[this.hashes.length - 1]
        );

        this.chain.push(block);
        this.hashes.push(block.calculateHash());

        return block;
    }

    verifyChain() {
        if (this.chain.length === 0) {
            return {
                valid: false,
                message: "Blockchain is empty."
            };
        }

        for (let i = 0; i < this.chain.length; i++) {
            const block = this.chain[i];

            if (block.index !== i) {
                return {
                    valid: false,
                    message: `Invalid block index at ${i}.`
                };
            }

            const expectedPreviousHash = i === 0
                ? GENESIS_PREVIOUS_HASH
                : this.hashes[i - 1];

            if (block.previousHash !== expectedPreviousHash) {
                return {
                    valid: false,
                    message: `Broken chain link at block ${i}.`
                };
            }

            if (
                block.merkleRoot !== merkleRoot(block.transactions)
            ) {
                return {
                    valid: false,
                    message: `Invalid Merkle root at block ${i}.`
                };
            }

            if (block.calculateHash() !== this.hashes[i]) {
                return {
                    valid: false,
                    message: `Block ${i} has been modified.`
                };
            }
        }

        return {
            valid: true,
            message: "Blockchain integrity verified."
        };
    }

    tamperWithBlock(index, transaction) {
        if (!Number.isInteger(index) ||
            index < 0 ||
            index >= this.chain.length) {
            throw new RangeError("Invalid block index.");
        }

        if (
            typeof transaction !== "string" ||
            transaction.trim().length === 0
        ) {
            throw new TypeError("Invalid transaction.");
        }

        this.chain[index].transactions[0] = transaction;
        this.chain[index].merkleRoot = merkleRoot(
            this.chain[index].transactions
        );
    }

    display() {
        this.chain.forEach((block, index) => {
            console.log(JSON.stringify({
                ...block,
                hash: this.hashes[index]
            }, null, 2));
        });
    }
}

function main() {
    const blockchain = new Blockchain();

    blockchain.addBlock([
        "Alice sends 10 coins to Bob",
        "Bob sends 3 coins to Charlie"
    ]);

    blockchain.addBlock([
        "Charlie sends 2 coins to David",
        "David sends 1 coin to Eve"
    ]);

    console.log("\nBLOCKCHAIN");
    blockchain.display();

    console.log("\nINITIAL VERIFICATION");
    console.log(blockchain.verifyChain());

    console.log("\nTAMPERING WITH BLOCK 1");

    blockchain.tamperWithBlock(
        1,
        "Alice sends 1000 coins to Mallory"
    );

    console.log("\nVERIFICATION AFTER TAMPERING");
    console.log(blockchain.verifyChain());
}

try {
    main();
} catch (error) {
    console.error("Execution error:", error.message);
    process.exitCode = 1;
}
