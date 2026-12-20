"use strict";

/** Day 116: bounded proof-of-work search and independent verification. */
const crypto = require("node:crypto");

function candidateHash(header, nonce) {
    if (typeof header !== "string" || !header ||
        !Number.isSafeInteger(nonce) || nonce < 0) {
        throw new TypeError("Invalid header or nonce.");
    }
    return crypto.createHash("sha256")
        .update(`${header}|${nonce}`).digest("hex");
}
function verifyProof(header, proof, difficulty) {
    if (!Number.isInteger(difficulty) || difficulty < 0 || difficulty > 5 ||
        !proof || !Number.isSafeInteger(proof.nonce) || proof.nonce < 0) return false;
    const digest = candidateHash(header, proof.nonce);
    return digest === proof.digest && digest.startsWith("0".repeat(difficulty));
}
function mine(header, difficulty, maxNonce = 2000000) {
    if (!Number.isInteger(difficulty) || difficulty < 0 || difficulty > 5 ||
        !Number.isSafeInteger(maxNonce) || maxNonce <= 0) {
        throw new Error("Invalid difficulty or search limit.");
    }
    for (let nonce = 0; nonce < maxNonce; nonce += 1) {
        const digest = candidateHash(header, nonce);
        if (digest.startsWith("0".repeat(difficulty))) {
            return { nonce, digest, attempts: nonce + 1 };
        }
    }
    throw new Error("Search limit reached without a proof.");
}

const header = "previous=000abc|merkle=123def|timestamp=1700000000";
const proof = mine(header, 3);
console.log({ ...proof, valid: verifyProof(header, proof, 3),
    tamperedHeaderRejected: !verifyProof(header + "|altered", proof, 3) });
