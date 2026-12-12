"use strict";

const crypto = require("crypto");

class Block {
    constructor(index, timestamp, data, previousHash) {
        if (!Number.isInteger(index) || index < 0) {
            throw new TypeError("Block index must be a non-negative integer.");
        }

        if (typeof previousHash !== "string" || previousHash.length === 0) {
            throw new TypeError("Previous hash is required.");
        }

        if (data === undefined || data === null) {
            throw new TypeError("Block data cannot be null or undefined.");
        }

        this.index = index;
        this.timestamp = timestamp;
        this.data = data;
        this.previousHash = previousHash;
        this.nonce = 0;
        this.hash = "";
    }

    calculateHash() {
        const payload = JSON.stringify({
            index: this.index,
            timestamp: this.timestamp,
            data: this.data,
            previousHash: this.previousHash,
            nonce: this.nonce
        });

        return crypto
            .createHash("sha256")
            .update(payload, "utf8")
            .digest("hex");
    }

    mine(difficulty) {
        const target = "0".repeat(difficulty);

        while (true) {
            this.hash = this.calculateHash();

            if (this.hash.startsWith(target)) {
                break;
            }

            this.nonce++;
        }
    }
}

class Blockchain {
    constructor(difficulty = 3) {
        if (!Number.isInteger(difficulty) ||
            difficulty < 1 ||
            difficulty > 5) {
            throw new RangeError("Difficulty must be between 1 and 5.");
        }

        this.difficulty = difficulty;
        this.chain = [this.createGenesisBlock()];
    }

    createGenesisBlock() {
        const genesis = new Block(
            0,
            Date.now(),
            { message: "Genesis Block" },
            "0"
        );

        genesis.mine(this.difficulty);
        return genesis;
    }

    addBlock(data) {
        if (data === null || data === undefined) {
            throw new TypeError("Block data is required.");
        }

        const previous = this.chain[this.chain.length - 1];

        const block = new Block(
            previous.index + 1,
            Date.now(),
            data,
            previous.hash
        );

        block.mine(this.difficulty);
        this.chain.push(block);

        return block;
    }

    validate() {
        if (this.chain.length === 0) {
            return false;
        }

        for (let i = 0; i < this.chain.length; i++) {
            const current = this.chain[i];

            if (current.index !== i) {
                return false;
            }

            if (current.hash !== current.calculateHash()) {
                return false;
            }

            if (!current.hash.startsWith("0".repeat(this.difficulty))) {
                return false;
            }

            if (i === 0) {
                if (current.previousHash !== "0") {
                    return false;
                }
            } else {
                const previous = this.chain[i - 1];

                if (current.previousHash !== previous.hash) {
                    return false;
                }

                if (current.timestamp < previous.timestamp) {
                    return false;
                }
            }
        }

        return true;
    }

    display() {
        console.log(JSON.stringify(this.chain, null, 2));
    }
}

function main() {
    const blockchain = new Blockchain(3);

    blockchain.addBlock({
        sender: "Alice",
        receiver: "Bob",
        amount: 100
    });

    blockchain.addBlock({
        sender: "Bob",
        receiver: "Charlie",
        amount: 40
    });

    blockchain.addBlock({
        sender: "Charlie",
        receiver: "David",
        amount: 15
    });

    console.log("BLOCKCHAIN STRUCTURE");
    console.log("====================");
    blockchain.display();

    console.log("\nCHAIN VALIDATION");
    console.log("================");
    console.log("Valid:", blockchain.validate());

    console.log("\nTAMPERING TEST");
    console.log("==============");

    blockchain.chain[1].data.amount = 9999;

    console.log("Valid after modification:", blockchain.validate());
}

try {
    main();
} catch (error) {
    console.error("Execution error:", error.message);
    process.exitCode = 1;
}
