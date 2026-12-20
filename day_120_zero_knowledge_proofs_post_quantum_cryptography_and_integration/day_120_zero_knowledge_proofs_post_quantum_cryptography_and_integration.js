"use strict";

/**
 * Day 120: tiny Schnorr-style proof verification and PQC algorithm roles.
 * WARNING: the group parameters are insecure classroom values only.
 */
const crypto = require("node:crypto");
const P = 23n;
const Q = 11n;
const G = 2n;

function modPow(base, exponent, modulus) {
    if (exponent < 0n || modulus <= 1n) throw new Error("Invalid modular power input.");
    let result = 1n;
    base %= modulus;
    while (exponent > 0n) {
        if (exponent & 1n) result = (result * base) % modulus;
        base = (base * base) % modulus;
        exponent >>= 1n;
    }
    return result;
}
function randomBelow(limit) {
    return BigInt(crypto.randomInt(Number(limit)));
}
function createToyProof(secret) {
    if (secret <= 0n || secret >= Q) throw new Error("Secret outside scalar range.");
    if (modPow(G, Q, P) !== 1n) throw new Error("Unexpected subgroup parameters.");
    const publicValue = modPow(G, secret, P);
    const nonce = randomBelow(Q - 1n) + 1n;
    const commitment = modPow(G, nonce, P);
    const challenge = randomBelow(Q); // verifier challenge in the interactive model
    const response = (nonce + challenge * secret) % Q;
    return { publicValue, commitment, challenge, response };
}
function verifyToyProof(proof) {
    if (proof.publicValue <= 0n || proof.publicValue >= P ||
        proof.commitment <= 0n || proof.commitment >= P ||
        proof.challenge < 0n || proof.challenge >= Q ||
        proof.response < 0n || proof.response >= Q) return false;
    const left = modPow(G, proof.response, P);
    const right = (proof.commitment *
        modPow(proof.publicValue, proof.challenge, P)) % P;
    return left === right;
}

const proof = createToyProof(7n);
console.log("toy proof:", Object.fromEntries(
    Object.entries(proof).map(([key, value]) => [key, value.toString()])
));
console.log("proof verifies:", verifyToyProof(proof));
const altered = { ...proof, response: (proof.response + 1n) % Q };
console.log("altered response rejected:", !verifyToyProof(altered));
console.log("PQC roles:", [
    ["FIPS 203", "ML-KEM", "key encapsulation"],
    ["FIPS 204", "ML-DSA", "digital signatures"],
    ["FIPS 205", "SLH-DSA", "stateless hash-based signatures"]
]);
console.log("WARNING: tiny group parameters are not secure.");
