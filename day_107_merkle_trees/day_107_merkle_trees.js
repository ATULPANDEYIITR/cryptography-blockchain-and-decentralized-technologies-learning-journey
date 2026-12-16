"use strict";

/**
 * Merkle Tree implementation using Node.js crypto.
 * Features: SHA-256 hashing, tree construction,
 * inclusion proof generation and proof verification.
 */

const crypto = require("node:crypto");

const HASH_SIZE = 32;

function sha256(data) {
    return crypto.createHash("sha256").update(data).digest();
}

function hashLeaf(data) {
    return sha256(
        Buffer.concat([
            Buffer.from([0x00]),
            Buffer.from(data, "utf8")
        ])
    );
}

function hashNode(left, right) {
    if (left.length !== HASH_SIZE || right.length !== HASH_SIZE) {
        throw new Error("Invalid child hash length.");
    }

    return sha256(
        Buffer.concat([
            Buffer.from([0x01]),
            left,
            right
        ])
    );
}

class MerkleTree {
    constructor(leaves) {
        if (!Array.isArray(leaves)) {
            throw new TypeError("Leaves must be an array.");
        }

        if (!leaves.every(item => typeof item === "string")) {
            throw new TypeError("Every leaf must be a string.");
        }

        this.leaves = [...leaves];
        this.levels = [];

        if (leaves.length === 0) {
            this.root = sha256(Buffer.from([0x02]));
            return;
        }

        this.levels.push(leaves.map(hashLeaf));

        while (this.levels[this.levels.length - 1].length > 1) {
            const current = this.levels[this.levels.length - 1];
            const next = [];

            for (let i = 0; i < current.length; i += 2) {
                const left = current[i];
                const right = current[i + 1] || left;

                next.push(hashNode(left, right));
            }

            this.levels.push(next);
        }

        this.root = this.levels[this.levels.length - 1][0];
    }

    getRoot() {
        return this.root.toString("hex");
    }

    getProof(index) {
        if (!Number.isSafeInteger(index) ||
            index < 0 ||
            index >= this.leaves.length) {
            throw new RangeError("Invalid leaf index.");
        }

        const proof = [];
        let position = index;

        for (const level of this.levels.slice(0, -1)) {
            let siblingIndex = position ^ 1;

            if (siblingIndex >= level.length) {
                siblingIndex = position;
            }

            proof.push({
                sibling: level[siblingIndex].toString("hex"),
                siblingIsLeft: siblingIndex < position
            });

            position = Math.floor(position / 2);
        }

        return proof;
    }

    static verify(data, proof, expectedRoot) {
        try {
            if (typeof data !== "string" ||
                !Array.isArray(proof) ||
                typeof expectedRoot !== "string" ||
                !/^[0-9a-fA-F]{64}$/.test(expectedRoot)) {
                return false;
            }

            let current = hashLeaf(data);

            for (const step of proof) {
                if (
                    !step ||
                    typeof step.sibling !== "string" ||
                    typeof step.siblingIsLeft !== "boolean" ||
                    !/^[0-9a-fA-F]{64}$/.test(step.sibling)
                ) {
                    return false;
                }

                const sibling = Buffer.from(step.sibling, "hex");

                current = step.siblingIsLeft
                    ? hashNode(sibling, current)
                    : hashNode(current, sibling);
            }

            const expected = Buffer.from(expectedRoot, "hex");

            return crypto.timingSafeEqual(current, expected);
        } catch {
            return false;
        }
    }
}

function main() {
    const args = process.argv.slice(2);
    const proofPosition = args.indexOf("--proof");

    let proofIndex = null;

    if (proofPosition !== -1) {
        if (
            proofPosition + 1 >= args.length ||
            !/^\d+$/.test(args[proofPosition + 1])
        ) {
            throw new Error("--proof requires a non-negative integer.");
        }

        proofIndex = Number(args[proofPosition + 1]);

        if (!Number.isSafeInteger(proofIndex)) {
            throw new Error("Proof index exceeds the safe integer range.");
        }

        args.splice(proofPosition, 2);
    }

    const leaves = args;

    const tree = new MerkleTree(leaves);

    const output = {
        leaf_count: leaves.length,
        root: tree.getRoot(),
        empty: leaves.length === 0
    };

    if (proofIndex !== null) {
        const proof = tree.getProof(proofIndex);

        output.proof_index = proofIndex;
        output.leaf = leaves[proofIndex];
        output.proof = proof;
        output.verified = MerkleTree.verify(
            leaves[proofIndex],
            proof,
            tree.getRoot()
        );
    }

    output.all_leaves_verified = leaves.every((leaf, index) =>
        MerkleTree.verify(
            leaf,
            tree.getProof(index),
            tree.getRoot()
        )
    );

    console.log(JSON.stringify(output, null, 2));
}

if (require.main === module) {
    try {
        main();
    } catch (error) {
        console.error(`Error: ${error.message}`);
        process.exitCode = 1;
    }
}

module.exports = { MerkleTree };
