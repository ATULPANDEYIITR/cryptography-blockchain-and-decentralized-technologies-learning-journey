"use strict";

/** Day 112: structural block validation with a deliberately small work target. */
const crypto = require("node:crypto");
const sha256 = value => crypto.createHash("sha256").update(value).digest("hex");

function merkleRoot(transactions) {
    if (!transactions.length) return sha256("EMPTY");
    let level = transactions.map(tx => sha256("LEAF|" + tx));
    while (level.length > 1) {
        if (level.length % 2) level.push(level[level.length - 1]);
        const next = [];
        for (let i = 0; i < level.length; i += 2) {
            next.push(sha256("NODE|" + level[i] + level[i + 1]));
        }
        level = next;
    }
    return level[0];
}
function headerHash(height, previousHash, timestamp, root, nonce) {
    return sha256(JSON.stringify([height, previousHash, timestamp, root, nonce]));
}
function buildBlock(parent, transactions, difficulty = 1) {
    if (!Array.isArray(transactions) || transactions.length === 0)
        throw new Error("A non-empty transaction list is required.");
    const root = merkleRoot(transactions);
    const timestamp = Math.max(Math.floor(Date.now() / 1000), parent.timestamp + 1);
    for (let nonce = 0; Number.isSafeInteger(nonce); nonce += 1) {
        const hash = headerHash(parent.height + 1, parent.hash, timestamp, root, nonce);
        if (hash.startsWith("0".repeat(difficulty))) {
            return { height: parent.height + 1, previousHash: parent.hash,
                timestamp, transactions, root, nonce, hash };
        }
    }
    throw new Error("Nonce space exhausted.");
}
function validateBlock(parent, block, difficulty = 1, maxTransactions = 100) {
    if (!block || block.height !== parent.height + 1 ||
        block.previousHash !== parent.hash ||
        block.timestamp <= parent.timestamp ||
        block.timestamp > Math.floor(Date.now() / 1000) + 7200 ||
        !Array.isArray(block.transactions) ||
        block.transactions.length < 1 ||
        block.transactions.length > maxTransactions) return false;
    if (block.root !== merkleRoot(block.transactions)) return false;
    const expected = headerHash(block.height, block.previousHash,
        block.timestamp, block.root, block.nonce);
    return expected === block.hash && expected.startsWith("0".repeat(difficulty));
}

const genesis = { height: 0, hash: "genesis-placeholder",
    timestamp: Math.floor(Date.now() / 1000) - 10 };
const candidate = buildBlock(genesis, ["tx-001", "tx-002"], 1);
console.log("valid block:", validateBlock(genesis, candidate, 1));
const tampered = { ...candidate, transactions: ["tx-001", "tx-altered"] };
console.log("tampered body rejected:", !validateBlock(genesis, tampered, 1));
