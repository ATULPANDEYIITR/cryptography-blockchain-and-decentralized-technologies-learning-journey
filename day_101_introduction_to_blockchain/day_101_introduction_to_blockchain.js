"use strict";

/*
 * Introduction to Blockchain
 *
 * Event-driven blockchain simulator using Node.js.
 *
 * Features:
 * - SHA-256 cryptographic hashing
 * - Transactions and digital identity simulation
 * - Merkle trees
 * - Proof-of-Work
 * - Mining and rewards
 * - EventEmitter notifications
 * - Asynchronous mining
 * - Mempool management
 * - Chain validation
 * - Fork detection
 * - Balance calculations
 * - JSON persistence
 */

const crypto = require("node:crypto");
const fs = require("node:fs/promises");
const { EventEmitter } = require("node:events");
const path = require("node:path");

const CONFIG = Object.freeze({
    difficulty: 3,
    miningReward: 10,
    maximumTransactions: 1000,
    maximumAmount: 1_000_000_000,
    maximumMiningIterations: 10_000_000
});

function sha256(value) {
    return crypto
        .createHash("sha256")
        .update(value, "utf8")
        .digest("hex");
}

function canonicalize(value) {
    if (Array.isArray(value)) {
        return `[${value.map(canonicalize).join(",")}]`;
    }

    if (value !== null && typeof value === "object") {
        return `{${Object.keys(value)
            .sort()
            .map(key => `${JSON.stringify(key)}:${canonicalize(value[key])}`)
            .join(",")}}`;
    }

    return JSON.stringify(value);
}

function validateAmount(amount) {
    if (
        typeof amount !== "number" ||
        !Number.isFinite(amount) ||
        amount <= 0 ||
        amount > CONFIG.maximumAmount
    ) {
        throw new TypeError("Invalid transaction amount");
    }

    if (!Number.isSafeInteger(Math.round(amount * 1e8))) {
        throw new RangeError("Amount exceeds supported precision");
    }

    return Math.round(amount * 1e8) / 1e8;
}

function merkleRoot(transactionIds) {
    if (transactionIds.length === 0) {
        return sha256("EMPTY_MERKLE_TREE");
    }

    let level = [...transactionIds];

    while (level.length > 1) {
        if (level.length % 2 !== 0) {
            level.push(level[level.length - 1]);
        }

        const next = [];

        for (let i = 0; i < level.length; i += 2) {
            next.push(sha256(level[i] + level[i + 1]));
        }

        level = next;
    }

    return level[0];
}

class Transaction {
    constructor(sender, recipient, amount) {
        if (
            typeof sender !== "string" ||
            typeof recipient !== "string"
        ) {
            throw new TypeError("Account identifiers must be strings");
        }

        this.sender = sender.trim();
        this.recipient = recipient.trim();
        this.amount = validateAmount(amount);
        this.timestamp = Date.now();
        this.nonce = crypto.randomBytes(16).toString("hex");

        if (!this.sender || !this.recipient) {
            throw new Error("Sender and recipient are required");
        }

        if (this.sender.length > 128 || this.recipient.length > 128) {
            throw new Error("Account identifier too long");
        }

        if (this.sender === this.recipient) {
            throw new Error("Self-transfers are not allowed");
        }

        this.signature = null;
        this.id = this.calculateId();
    }

    unsignedData() {
        return {
            sender: this.sender,
            recipient: this.recipient,
            amount: this.amount,
            timestamp: this.timestamp,
            nonce: this.nonce
        };
    }

    calculateId() {
        return sha256(canonicalize(this.unsignedData()));
    }

    sign(privateKey) {
        if (!privateKey || typeof privateKey !== "string") {
            throw new Error("A private signing key is required");
        }

        const message = canonicalize(this.unsignedData());

        this.signature = crypto
            .createHmac("sha256", privateKey)
            .update(message)
            .digest("hex");

        return this.signature;
    }

    verify(privateKey) {
        if (!this.signature || !privateKey) {
            return false;
        }

        const expected = crypto
            .createHmac("sha256", privateKey)
            .update(canonicalize(this.unsignedData()))
            .digest();

        const supplied = Buffer.from(this.signature, "hex");

        return (
            supplied.length === expected.length &&
            crypto.timingSafeEqual(supplied, expected)
        );
    }

    toJSON() {
        return {
            ...this.unsignedData(),
            id: this.id,
            signature: this.signature
        };
    }

    static fromJSON(data) {
        const transaction = Object.create(Transaction.prototype);

        transaction.sender = data.sender;
        transaction.recipient = data.recipient;
        transaction.amount = validateAmount(data.amount);
        transaction.timestamp = data.timestamp;
        transaction.nonce = data.nonce;
        transaction.signature = data.signature;
        transaction.id = data.id;

        if (transaction.calculateId() !== transaction.id) {
            throw new Error("Transaction integrity check failed");
        }

        return transaction;
    }
}

class Block {
    constructor(index, previousHash, transactions, difficulty) {
        this.index = index;
        this.timestamp = Date.now();
        this.previousHash = previousHash;
        this.transactions = transactions;
        this.difficulty = difficulty;
        this.nonce = 0;
        this.hash = null;
    }

    getHeader() {
        return {
            index: this.index,
            timestamp: this.timestamp,
            previousHash: this.previousHash,
            merkleRoot: merkleRoot(
                this.transactions.map(tx => tx.id)
            ),
            difficulty: this.difficulty,
            nonce: this.nonce
        };
    }

    calculateHash() {
        return sha256(canonicalize(this.getHeader()));
    }

    mineSync(maxIterations = CONFIG.maximumMiningIterations) {
        const target = "0".repeat(this.difficulty);

        for (let iteration = 0; iteration < maxIterations; iteration++) {
            const candidate = this.calculateHash();

            if (candidate.startsWith(target)) {
                this.hash = candidate;
                return iteration + 1;
            }

            this.nonce++;
        }

        throw new Error("Mining iteration limit exceeded");
    }

    async mineAsync() {
        const target = "0".repeat(this.difficulty);
        const batchSize = 5000;

        while (true) {
            for (let i = 0; i < batchSize; i++) {
                const candidate = this.calculateHash();

                if (candidate.startsWith(target)) {
                    this.hash = candidate;
                    return this;
                }

                this.nonce++;

                if (this.nonce > CONFIG.maximumMiningIterations) {
                    throw new Error("Mining limit exceeded");
                }
            }

            // Allow pending event-loop operations to execute.
            await new Promise(resolve => setImmediate(resolve));
        }
    }

    toJSON() {
        return {
            ...this.getHeader(),
            transactions: this.transactions.map(tx => tx.toJSON()),
            hash: this.hash
        };
    }

    static fromJSON(data) {
        const block = new Block(
            data.index,
            data.previousHash,
            data.transactions.map(Transaction.fromJSON),
            data.difficulty
        );

        block.timestamp = data.timestamp;
        block.nonce = data.nonce;
        block.hash = data.hash;

        return block;
    }
}

class Blockchain extends EventEmitter {
    constructor(difficulty = CONFIG.difficulty) {
        super();

        if (!Number.isInteger(difficulty) || difficulty < 1 || difficulty > 6) {
            throw new Error("Difficulty must be an integer from 1 to 6");
        }

        this.difficulty = difficulty;
        this.miningReward = CONFIG.miningReward;
        this.chain = [];
        this.mempool = new Map();
        this.confirmed = new Set();
        this.mining = false;

        this.createGenesisBlock();
    }

    createGenesisBlock() {
        const genesis = new Block(
            0,
            "0".repeat(64),
            [],
            this.difficulty
        );

        genesis.timestamp = 1700000000000;
        genesis.mineSync();

        this.chain.push(genesis);
    }

    get latestBlock() {
        return this.chain[this.chain.length - 1];
    }

    addTransaction(transaction) {
        if (!(transaction instanceof Transaction)) {
            throw new TypeError("Expected a Transaction instance");
        }

        if (transaction.calculateId() !== transaction.id) {
            throw new Error("Invalid transaction ID");
        }

        if (
            this.confirmed.has(transaction.id) ||
            this.mempool.has(transaction.id)
        ) {
            throw new Error("Duplicate transaction");
        }

        if (this.mempool.size >= CONFIG.maximumTransactions) {
            throw new Error("Mempool capacity reached");
        }

        this.mempool.set(transaction.id, transaction);

        this.emit("transaction:accepted", transaction);

        return transaction.id;
    }

    async minePendingTransactions(minerAddress) {
        if (this.mining) {
            throw new Error("Mining is already in progress");
        }

        if (typeof minerAddress !== "string" || !minerAddress.trim()) {
            throw new Error("Valid miner address required");
        }

        if (this.mempool.size === 0) {
            throw new Error("Mempool is empty");
        }

        this.mining = true;

        // Snapshot the mempool so newly arriving transactions remain pending.
        const snapshot = [...this.mempool.values()];

        const reward = new Transaction(
            "NETWORK",
            minerAddress.trim(),
            this.miningReward
        );

        const block = new Block(
            this.chain.length,
            this.latestBlock.hash,
            [...snapshot, reward],
            this.difficulty
        );

        try {
            this.emit("mining:started", block);

            await block.mineAsync();

            // Ensure the chain has not changed during mining.
            if (block.previousHash !== this.latestBlock.hash) {
                throw new Error("Chain changed during mining");
            }

            this.chain.push(block);

            for (const transaction of snapshot) {
                this.mempool.delete(transaction.id);
                this.confirmed.add(transaction.id);
            }

            this.confirmed.add(reward.id);

            this.emit("block:mined", block);

            return block;
        } catch (error) {
            this.emit("mining:error", error);
            throw error;
        } finally {
            this.mining = false;
        }
    }

    getBalance(address) {
        let balance = 0;

        for (const block of this.chain) {
            for (const transaction of block.transactions) {
                if (transaction.sender === address) {
                    balance -= transaction.amount;
                }

                if (transaction.recipient === address) {
                    balance += transaction.amount;
                }
            }
        }

        return Number(balance.toFixed(8));
    }

    validateChain() {
        if (this.chain.length === 0) {
            return { valid: false, reason: "Empty chain" };
        }

        const genesis = this.chain[0];

        if (
            genesis.index !== 0 ||
            genesis.previousHash !== "0".repeat(64) ||
            genesis.hash !== genesis.calculateHash()
        ) {
            return { valid: false, reason: "Invalid genesis block" };
        }

        const seen = new Set();

        for (let i = 1; i < this.chain.length; i++) {
            const current = this.chain[i];
            const previous = this.chain[i - 1];

            if (current.index !== i) {
                return { valid: false, reason: "Invalid block index" };
            }

            if (current.previousHash !== previous.hash) {
                return { valid: false, reason: "Broken block linkage" };
            }

            if (current.timestamp < previous.timestamp) {
                return { valid: false, reason: "Invalid block timestamp" };
            }

            if (current.hash !== current.calculateHash()) {
                return { valid: false, reason: "Block hash mismatch" };
            }

            if (
                !current.hash.startsWith(
                    "0".repeat(current.difficulty)
                )
            ) {
                return { valid: false, reason: "Invalid proof-of-work" };
            }

            for (const transaction of current.transactions) {
                if (transaction.calculateId() !== transaction.id) {
                    return { valid: false, reason: "Invalid transaction" };
                }

                if (seen.has(transaction.id)) {
                    return { valid: false, reason: "Duplicate transaction" };
                }

                seen.add(transaction.id);
            }
        }

        return { valid: true, reason: "Blockchain is valid" };
    }

    async save(filename) {
        const data = {
            difficulty: this.difficulty,
            miningReward: this.miningReward,
            chain: this.chain.map(block => block.toJSON())
        };

        const destination = path.resolve(filename);
        const temporary = `${destination}.tmp`;

        try {
            await fs.writeFile(
                temporary,
                JSON.stringify(data, null, 2),
                { encoding: "utf8", mode: 0o600 }
            );

            await fs.rename(temporary, destination);
        } catch (error) {
            await fs.rm(temporary, { force: true }).catch(() => {});
            throw new Error(`Persistence failed: ${error.message}`);
        }
    }

    static async load(filename) {
        const data = JSON.parse(
            await fs.readFile(filename, "utf8")
        );

        const blockchain = new Blockchain(data.difficulty);

        blockchain.miningReward = validateAmount(data.miningReward);
        blockchain.chain = data.chain.map(Block.fromJSON);

        const validation = blockchain.validateChain();

        if (!validation.valid) {
            throw new Error(validation.reason);
        }

        blockchain.confirmed = new Set(
            blockchain.chain.flatMap(block =>
                block.transactions.map(tx => tx.id)
            )
        );

        return blockchain;
    }

    getStatistics() {
        return {
            blocks: this.chain.length,
            transactions: this.confirmed.size,
            pending: this.mempool.size,
            difficulty: this.difficulty,
            latestHash: this.latestBlock.hash,
            valid: this.validateChain().valid
        };
    }
}

async function main() {
    console.log("\n=== EVENT-DRIVEN BLOCKCHAIN ===\n");

    const blockchain = new Blockchain(3);

    blockchain.on("transaction:accepted", tx => {
        console.log(`Accepted transaction: ${tx.id.slice(0, 16)}`);
    });

    blockchain.on("mining:started", block => {
        console.log(`Mining block ${block.index}...`);
    });

    blockchain.on("block:mined", block => {
        console.log(`Block confirmed: ${block.hash}`);
    });

    blockchain.on("mining:error", error => {
        console.error("Mining failure:", error.message);
    });

    const transactions = [
        new Transaction("Alice", "Bob", 25.5),
        new Transaction("Bob", "Charlie", 5.25),
        new Transaction("Charlie", "David", 2.0)
    ];

    for (const transaction of transactions) {
        blockchain.addTransaction(transaction);
    }

    const block = await blockchain.minePendingTransactions("Miner-01");

    console.log("\nBlock details:");
    console.log(JSON.stringify(block.toJSON(), null, 2));

    console.log("\nAccount balances:");

    for (const account of [
        "Alice",
        "Bob",
        "Charlie",
        "David",
        "Miner-01"
    ]) {
        console.log(`${account}: ${blockchain.getBalance(account)}`);
    }

    console.log("\nValidation:");
    console.log(blockchain.validateChain());

    console.log("\nStatistics:");
    console.log(blockchain.getStatistics());

    await blockchain.save("blockchain_js.json");

    const restored = await Blockchain.load("blockchain_js.json");

    console.log("\nRestored chain:", restored.validateChain());

    // A changed transaction must invalidate its containing block.
    block.transactions[0].amount = 100;

    console.log("\nTamper detection:", blockchain.validateChain());

    block.transactions[0].amount = 25.5;

    if (!blockchain.validateChain().valid) {
        throw new Error("Restored transaction did not recover chain integrity");
    }

    console.log("\nAll blockchain demonstrations completed.");
}

main().catch(error => {
    console.error("Application failure:", error.message);
    process.exitCode = 1;
});
