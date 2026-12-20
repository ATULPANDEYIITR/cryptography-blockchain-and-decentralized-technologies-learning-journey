"use strict";

/** Day 114: educational hash-linked blockchain with low-cost proof of work. */
const crypto = require("node:crypto");
const sha256 = text => crypto.createHash("sha256").update(text).digest("hex");

class Block {
    constructor(index, transactions, previousHash, timestamp = Math.floor(Date.now() / 1000)) {
        if (!Number.isSafeInteger(index) || index < 0 ||
            !Array.isArray(transactions) || transactions.length === 0 ||
            transactions.some(tx => typeof tx !== "string" || tx.length === 0)) {
            throw new Error("Invalid block fields.");
        }
        this.index = index;
        this.timestamp = timestamp;
        this.transactions = [...transactions];
        this.previousHash = previousHash;
        this.nonce = 0;
        this.hash = "";
    }
    calculateHash() {
        return sha256(JSON.stringify([
            this.index, this.timestamp, this.transactions, this.previousHash, this.nonce
        ]));
    }
    mine(difficulty) {
        if (!Number.isInteger(difficulty) || difficulty < 0 || difficulty > 4)
            throw new Error("Teaching difficulty must be between 0 and 4.");
        const target = "0".repeat(difficulty);
        do { this.hash = this.calculateHash(); this.nonce += 1; }
        while (!this.hash.startsWith(target));
        this.nonce -= 1;
    }
}
class Blockchain {
    constructor(difficulty = 2) {
        this.difficulty = difficulty;
        const genesis = new Block(0, ["genesis"], "0".repeat(64));
        genesis.mine(0);
        this.chain = [genesis];
    }
    addBlock(transactions) {
        const parent = this.chain[this.chain.length - 1];
        const block = new Block(this.chain.length, transactions, parent.hash);
        block.mine(this.difficulty);
        this.chain.push(block);
        return block;
    }
    isValid() {
        return this.chain.every((block, index) => {
            if (block.index !== index || block.calculateHash() !== block.hash) return false;
            if (index === 0) return block.previousHash === "0".repeat(64);
            return block.previousHash === this.chain[index - 1].hash &&
                block.hash.startsWith("0".repeat(this.difficulty));
        });
    }
}

const chain = new Blockchain(2);
chain.addBlock(["Alice pays Bob 10 units", "Carol pays Dan 4 units"]);
chain.addBlock(["Bob pays Erin 3 units"]);
console.log("block_count:", chain.chain.length);
console.log("chain_valid:", chain.isValid());
chain.chain[1].transactions[0] = "tampered transaction";
console.log("tampering_detected:", !chain.isValid());
