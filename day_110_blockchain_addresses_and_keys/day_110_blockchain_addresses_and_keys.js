"use strict";

/** Day 110: Base58Check-style address encoding. This is a format exercise. */
const crypto = require("node:crypto");
const ALPHABET = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";

function sha256(data) {
    return crypto.createHash("sha256").update(data).digest();
}
function checksum(data) {
    return sha256(sha256(data)).subarray(0, 4);
}
function base58Encode(buffer) {
    if (!Buffer.isBuffer(buffer) || buffer.length === 0) {
        throw new TypeError("A non-empty Buffer is required.");
    }
    let zeros = 0;
    while (zeros < buffer.length && buffer[zeros] === 0) zeros++;
    let value = BigInt("0x" + buffer.toString("hex"));
    let output = "";
    while (value > 0n) {
        const remainder = Number(value % 58n);
        output = ALPHABET[remainder] + output;
        value /= 58n;
    }
    return "1".repeat(zeros) + output;
}
function base58Decode(text) {
    if (typeof text !== "string" || text.length === 0) {
        throw new TypeError("Address cannot be empty.");
    }
    let value = 0n;
    for (const ch of text) {
        const digit = ALPHABET.indexOf(ch);
        if (digit < 0) throw new Error("Invalid Base58 character.");
        value = value * 58n + BigInt(digit);
    }
    let hex = value === 0n ? "" : value.toString(16).padStart(
        Math.ceil(value.toString(16).length / 2) * 2, "0"
    );
    const body = hex ? Buffer.from(hex, "hex") : Buffer.alloc(0);
    const zeros = text.match(/^1*/)[0].length;
    return Buffer.concat([Buffer.alloc(zeros), body]);
}
function encodeAddress(version, payload) {
    if (!Number.isInteger(version) || version < 0 || version > 255 ||
        !Buffer.isBuffer(payload) || payload.length !== 20) {
        throw new Error("Expected one-byte version and 20-byte payload.");
    }
    const body = Buffer.concat([Buffer.from([version]), payload]);
    return base58Encode(Buffer.concat([body, checksum(body)]));
}
function decodeAddress(address) {
    const decoded = base58Decode(address);
    if (decoded.length !== 25) throw new Error("Decoded address must be 25 bytes.");
    const body = decoded.subarray(0, 21);
    if (!crypto.timingSafeEqual(decoded.subarray(21), checksum(body))) {
        throw new Error("Address checksum mismatch.");
    }
    return { version: body[0], payload: body.subarray(1) };
}

const payload = Buffer.from("00112233445566778899aabbccddeeff00112233", "hex");
const address = encodeAddress(0x6f, payload); // illustrative test-network version
const decoded = decodeAddress(address);
console.log({ address, version: decoded.version, roundTrip: decoded.payload.equals(payload) });
