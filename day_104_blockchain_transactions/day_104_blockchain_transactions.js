"use strict";

/*
 * Blockchain Transaction Ledger
 * JavaScript implementation using Node.js crypto.
 *
 * Input:
 * sender,recipient,amount_minor,timestamp_epoch
 */

const crypto = require("node:crypto");
const readline = require("node:readline");

const GENESIS_HASH = "0".repeat(64);

const INITIAL_BALANCES = {
    alice: 100000,
    bob: 50000,
    carol: 0
};

const ACCOUNT_PATTERN = /^[a-zA-Z][a-zA-Z0-9_]{0,31}$/;

class BlockchainLedger {
    constructor(initialBalances) {
        if (
            !initialBalances ||
            Object.keys(initialBalances).length === 0
        ) {
            throw new Error("At least one account is required.");
        }

        this.initialBalances = { ...initialBalances };
        this.balances = { ...initialBalances };
        this.transactions = [];
        this.lastHash = GENESIS_HASH;
        this.lastTimestamp = 0;

        for (const [account, balance] of Object.entries(initialBalances)) {
            if (!ACCOUNT_PATTERN.test(account)) {
                throw new Error(`Invalid account: ${account}`);
            }

            if (
                !Number.isSafeInteger(balance) ||
                balance < 0
            ) {
                throw new Error("Invalid initial balance.");
            }
        }
    }

    static calculateHash(
        transactionId,
        sender,
        recipient,
        amountMinor,
        timestamp,
        previousHash
    ) {
        const payload = [
            transactionId,
            sender,
            recipient,
            amountMinor,
            timestamp,
            previousHash
        ].join("|");

        return crypto
            .createHash("sha256")
            .update(payload, "utf8")
            .digest("hex");
    }

    transfer(sender, recipient, amountMinor, timestamp) {
        if (
            typeof sender !== "string" ||
            !ACCOUNT_PATTERN.test(sender)
        ) {
            throw new Error("Invalid sender account.");
        }

        if (
            typeof recipient !== "string" ||
            !ACCOUNT_PATTERN.test(recipient)
        ) {
            throw new Error("Invalid recipient account.");
        }

        if (
            !Object.hasOwn(this.balances, sender) ||
            !Object.hasOwn(this.balances, recipient)
        ) {
            throw new Error("Unknown account.");
        }

        if (sender === recipient) {
            throw new Error("Self-transfers are not permitted.");
        }

        if (
            !Number.isSafeInteger(amountMinor) ||
            amountMinor <= 0
        ) {
            throw new Error("Invalid transaction amount.");
        }

        if (
            !Number.isSafeInteger(timestamp) ||
            timestamp <= 0 ||
            timestamp < this.lastTimestamp
        ) {
            throw new Error("Invalid or out-of-order timestamp.");
        }

        if (this.balances[sender] < amountMinor) {
            throw new Error("Insufficient funds.");
        }

        if (
            !Number.isSafeInteger(
                this.balances[recipient] + amountMinor
            )
        ) {
            throw new Error("Recipient balance overflow.");
        }

        const transactionId = this.transactions.length + 1;
        const previousHash = this.lastHash;

        const transactionHash = BlockchainLedger.calculateHash(
            transactionId,
            sender,
            recipient,
            amountMinor,
            timestamp,
            previousHash
        );

        const transaction = Object.freeze({
            transaction_id: transactionId,
            sender,
            recipient,
            amount_minor: amountMinor,
            timestamp,
            previous_hash: previousHash,
            transaction_hash: transactionHash
        });

        // Apply changes after every validation succeeds.
        this.balances[sender] -= amountMinor;
        this.balances[recipient] += amountMinor;

        this.transactions.push(transaction);
        this.lastHash = transactionHash;
        this.lastTimestamp = timestamp;

        return transaction;
    }

    verifyChain() {
        const balances = { ...this.initialBalances };
        let previousHash = GENESIS_HASH;
        let previousTimestamp = 0;

        for (let index = 0; index < this.transactions.length; index++) {
            const tx = this.transactions[index];

            if (tx.transaction_id !== index + 1) return false;
            if (tx.previous_hash !== previousHash) return false;
            if (!Object.hasOwn(balances, tx.sender)) return false;
            if (!Object.hasOwn(balances, tx.recipient)) return false;
            if (tx.sender === tx.recipient) return false;
            if (!Number.isSafeInteger(tx.amount_minor) || tx.amount_minor <= 0) {
                return false;
            }
            if (
                !Number.isSafeInteger(tx.timestamp) ||
                tx.timestamp <= 0 ||
                tx.timestamp < previousTimestamp
            ) {
                return false;
            }
            if (balances[tx.sender] < tx.amount_minor) return false;

            if (
                !Number.isSafeInteger(
                    balances[tx.recipient] + tx.amount_minor
                )
            ) {
                return false;
            }

            const expectedHash = BlockchainLedger.calculateHash(
                tx.transaction_id,
                tx.sender,
                tx.recipient,
                tx.amount_minor,
                tx.timestamp,
                tx.previous_hash
            );

            if (expectedHash !== tx.transaction_hash) return false;

            balances[tx.sender] -= tx.amount_minor;
            balances[tx.recipient] += tx.amount_minor;

            previousHash = tx.transaction_hash;
            previousTimestamp = tx.timestamp;
        }

        return (
            JSON.stringify(balances) === JSON.stringify(this.balances) &&
            previousHash === this.lastHash
        );
    }

    export() {
        return {
            chain_valid: this.verifyChain(),
            transaction_count: this.transactions.length,
            balances_minor_units: this.balances,
            transactions: this.transactions
        };
    }
}

async function main() {
    const ledger = new BlockchainLedger(INITIAL_BALANCES);
    const lines = [];

    const rl = readline.createInterface({
        input: process.stdin,
        crlfDelay: Infinity
    });

    for await (const line of rl) {
        if (line.trim()) {
            lines.push(line.trim());
        }
    }

    if (lines.length === 0) {
        lines.push(
            "alice,bob,10000,1765500000",
            "bob,carol,2500,1765500100"
        );
    }

    for (let i = 0; i < lines.length; i++) {
        try {
            const fields = lines[i].split(",");

            if (fields.length !== 4) {
                throw new Error("Expected four comma-separated fields.");
            }

            const sender = fields[0].trim();
            const recipient = fields[1].trim();
            const amount = Number(fields[2].trim());
            const timestamp = Number(fields[3].trim());

            const tx = ledger.transfer(
                sender,
                recipient,
                amount,
                timestamp
            );

            console.log(
                `ACCEPTED: Transaction #${tx.transaction_id} ` +
                `Hash=${tx.transaction_hash}`
            );
        } catch (error) {
            console.error(
                `REJECTED: Line ${i + 1}: ${error.message}`
            );
        }
    }

    const result = ledger.export();

    console.log("\nBLOCKCHAIN LEDGER");
    console.log(JSON.stringify(result, null, 2));

    if (!result.chain_valid) {
        console.error("SECURITY ERROR: Chain verification failed.");
        process.exitCode = 1;
    }
}

main().catch(error => {
    console.error("FATAL ERROR:", error.message);
    process.exitCode = 1;
});
