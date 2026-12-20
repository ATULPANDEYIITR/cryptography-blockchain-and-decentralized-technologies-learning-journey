"use strict";

/**
 * Day 109: watch-only wallet metadata.
 * This example deliberately does not generate, import, or store private keys.
 */
const crypto = require("node:crypto");

function createWatchOnlyWallet(walletId, network, publicKeyHex) {
    if (typeof walletId !== "string" || walletId.trim() === "") {
        throw new TypeError("Wallet identifier is required.");
    }
    if (!["mainnet", "testnet", "regtest"].includes(network)) {
        throw new Error("Unsupported network label.");
    }
    if (typeof publicKeyHex !== "string" ||
        !/^(?:[0-9a-fA-F]{2}){32,}$/.test(publicKeyHex)) {
        throw new Error("Public key must be even-length hexadecimal of at least 32 bytes.");
    }

    const publicKey = Buffer.from(publicKeyHex, "hex");
    const fingerprint = crypto.createHash("sha256")
        .update(publicKey).digest("hex").slice(0, 24);

    return Object.freeze({
        walletId,
        network,
        publicKeyHex: publicKeyHex.toLowerCase(),
        publicKeyFingerprint: fingerprint,
        canSign: false
    });
}

const demoPublicKey = "04" + "11".repeat(32); // synthetic fixture
const wallet = createWatchOnlyWallet("wallet-demo-01", "testnet", demoPublicKey);

console.log({
    walletId: wallet.walletId,
    network: wallet.network,
    fingerprint: wallet.publicKeyFingerprint,
    canSign: wallet.canSign,
    privateKeyStored: false
});
