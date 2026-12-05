"use strict";

/**
 * Shamir Secret Sharing
 *
 * Event-driven implementation using Node.js.
 *
 * Features:
 * - BigInt finite-field arithmetic.
 * - Cryptographically secure coefficient generation.
 * - Threshold-based distribution.
 * - Lagrange interpolation.
 * - EventEmitter workflow monitoring.
 * - Share validation and reconstruction.
 * - Automated verification.
 *
 * Runtime: Node.js 18+
 * Dependencies: Node.js standard library.
 */

const crypto = require("node:crypto");
const { EventEmitter } = require("node:events");

const PRIME = 2147483647n;

class SecretSharingError extends Error {}
class InvalidConfigurationError extends SecretSharingError {}
class InvalidShareError extends SecretSharingError {}
class InsufficientSharesError extends SecretSharingError {}
class DuplicateShareError extends SecretSharingError {}

/**
 * Generate an unbiased cryptographically secure field element.
 *
 * Rejection sampling avoids modulo bias.
 */
function secureRandomFieldElement() {
    const range = PRIME;
    const maximum = 0x100000000n;
    const limit = maximum - (maximum % range);

    while (true) {
        const bytes = crypto.randomBytes(4);
        const value = BigInt(bytes.readUInt32BE(0));

        if (value < limit) {
            return value % range;
        }
    }
}

function mod(value, prime = PRIME) {
    return ((value % prime) + prime) % prime;
}

function modPow(base, exponent, prime = PRIME) {
    if (exponent < 0n) {
        throw new RangeError("Negative exponents are unsupported.");
    }

    let result = 1n;
    base = mod(base, prime);

    while (exponent > 0n) {
        if (exponent & 1n) {
            result = mod(result * base, prime);
        }

        base = mod(base * base, prime);
        exponent >>= 1n;
    }

    return result;
}

function modInverse(value, prime = PRIME) {
    value = mod(value, prime);

    if (value === 0n) {
        throw new InvalidShareError(
            "Zero has no multiplicative inverse."
        );
    }

    // Fermat's little theorem, since prime is prime.
    return modPow(value, prime - 2n, prime);
}

class Share {
    constructor(x, y) {
        this.x = x;
        this.y = y;
        Object.freeze(this);
    }

    validate() {
        if (
            typeof this.x !== "bigint" ||
            typeof this.y !== "bigint"
        ) {
            throw new InvalidShareError(
                "Share coordinates must be BigInt values."
            );
        }

        if (this.x <= 0n || this.x >= PRIME) {
            throw new InvalidShareError("Invalid x coordinate.");
        }

        if (this.y < 0n || this.y >= PRIME) {
            throw new InvalidShareError("Invalid y coordinate.");
        }
    }

    toJSON() {
        return {
            x: this.x.toString(),
            y: this.y.toString()
        };
    }

    static fromJSON(record) {
        if (
            record === null ||
            typeof record !== "object" ||
            Array.isArray(record) ||
            Object.keys(record).length !== 2 ||
            !Object.hasOwn(record, "x") ||
            !Object.hasOwn(record, "y") ||
            typeof record.x !== "string" ||
            typeof record.y !== "string" ||
            !/^[0-9]+$/.test(record.x) ||
            !/^[0-9]+$/.test(record.y)
        ) {
            throw new InvalidShareError("Malformed serialized share.");
        }

        const share = new Share(
            BigInt(record.x),
            BigInt(record.y)
        );

        share.validate();
        return share;
    }
}

class SecretSharing extends EventEmitter {
    constructor() {
        super();
        this.activeSessions = new Map();
    }

    validateConfiguration(secret, threshold, participants) {
        if (
            typeof secret !== "bigint" ||
            secret < 0n ||
            secret >= PRIME
        ) {
            throw new InvalidConfigurationError(
                "Secret must be a BigInt within the field."
            );
        }

        if (
            !Number.isSafeInteger(threshold) ||
            !Number.isSafeInteger(participants) ||
            threshold < 2 ||
            threshold > participants ||
            participants >= Number(PRIME)
        ) {
            throw new InvalidConfigurationError(
                "Require 2 <= threshold <= participants < prime."
            );
        }
    }

    evaluatePolynomial(coefficients, x) {
        let result = 0n;

        for (let i = coefficients.length - 1; i >= 0; i--) {
            result = mod(result * x + coefficients[i]);
        }

        return result;
    }

    split(secret, threshold, participants, sessionId) {
        this.validateConfiguration(
            secret,
            threshold,
            participants
        );

        if (
            typeof sessionId !== "string" ||
            sessionId.length < 1 ||
            sessionId.length > 100
        ) {
            throw new InvalidConfigurationError(
                "Invalid session identifier."
            );
        }

        if (this.activeSessions.has(sessionId)) {
            throw new InvalidConfigurationError(
                "Session identifier already exists."
            );
        }

        const coefficients = [
            secret,
            ...Array.from(
                { length: threshold - 1 },
                secureRandomFieldElement
            )
        ];

        const shares = [];

        for (let i = 1; i <= participants; i++) {
            const x = BigInt(i);

            shares.push(
                new Share(
                    x,
                    this.evaluatePolynomial(coefficients, x)
                )
            );
        }

        this.activeSessions.set(sessionId, {
            threshold,
            participants,
            shareCount: shares.length,
            createdAt: new Date().toISOString()
        });

        // Do not expose the secret or polynomial coefficients in events.
        this.emit("sharesGenerated", {
            sessionId,
            threshold,
            participants
        });

        return Object.freeze(shares);
    }

    validateShares(shares) {
        if (!Array.isArray(shares) || shares.length === 0) {
            throw new InsufficientSharesError(
                "At least one share is required."
            );
        }

        if (shares.length >= Number(PRIME)) {
            throw new InvalidShareError("Too many shares.");
        }

        const coordinates = new Set();

        for (const share of shares) {
            if (!(share instanceof Share)) {
                throw new InvalidShareError("Unexpected share type.");
            }

            share.validate();

            if (coordinates.has(share.x.toString())) {
                throw new DuplicateShareError(
                    "Duplicate x coordinate detected."
                );
            }

            coordinates.add(share.x.toString());
        }
    }

    reconstruct(shares, threshold) {
        if (
            !Number.isSafeInteger(threshold) ||
            threshold < 2
        ) {
            throw new InvalidConfigurationError(
                "Invalid reconstruction threshold."
            );
        }

        this.validateShares(shares);

        if (shares.length < threshold) {
            throw new InsufficientSharesError(
                `Required ${threshold}, received ${shares.length}.`
            );
        }

        let secret = 0n;

        for (const current of shares) {
            let numerator = 1n;
            let denominator = 1n;

            for (const other of shares) {
                if (current.x === other.x) {
                    continue;
                }

                numerator = mod(
                    numerator * (-other.x)
                );

                denominator = mod(
                    denominator * (current.x - other.x)
                );
            }

            const inverse = modInverse(denominator);

            const coefficient = mod(
                numerator * inverse
            );

            secret = mod(
                secret + current.y * coefficient
            );
        }

        this.emit("secretReconstructed", {
            sharesUsed: shares.length,
            threshold
        });

        return secret;
    }

    getSession(sessionId) {
        const session = this.activeSessions.get(sessionId);

        if (!session) {
            throw new InvalidConfigurationError(
                "Unknown sharing session."
            );
        }

        return Object.freeze({ ...session });
    }
}

function runTests() {
    const sharing = new SecretSharing();

    const secret = 123456789n;
    const threshold = 3;
    const shares = sharing.split(
        secret,
        threshold,
        5,
        "DEMO-SESSION"
    );

    // All threshold-sized combinations must reconstruct correctly.
    for (let i = 0; i < shares.length; i++) {
        for (let j = i + 1; j < shares.length; j++) {
            for (let k = j + 1; k < shares.length; k++) {
                const recovered = sharing.reconstruct(
                    [shares[i], shares[j], shares[k]],
                    threshold
                );

                if (recovered !== secret) {
                    throw new Error("Reconstruction test failed.");
                }
            }
        }
    }

    try {
        sharing.reconstruct(shares.slice(0, 2), threshold);
        throw new Error("Insufficient-share test failed.");
    } catch (error) {
        if (!(error instanceof InsufficientSharesError)) {
            throw error;
        }
    }

    try {
        sharing.reconstruct(
            [shares[0], shares[0], shares[1]],
            threshold
        );

        throw new Error("Duplicate-share test failed.");
    } catch (error) {
        if (!(error instanceof DuplicateShareError)) {
            throw error;
        }
    }

    // Serialization round trip.
    const serialized = JSON.stringify(shares);
    const restored = JSON.parse(serialized).map(
        Share.fromJSON
    );

    if (sharing.reconstruct(restored, threshold) !== secret) {
        throw new Error("Serialization test failed.");
    }

    console.log("All JavaScript tests passed.");
}

async function main() {
    const sharing = new SecretSharing();

    sharing.on("sharesGenerated", event => {
        console.log("Distribution event:", event);
    });

    sharing.on("secretReconstructed", event => {
        console.log("Reconstruction event:", event);
    });

    const secret = 123456789n;

    const shares = sharing.split(
        secret,
        3,
        5,
        "PRODUCTION-DEMO"
    );

    console.log("\nGenerated participant shares:");

    for (const share of shares) {
        console.log(
            `Participant ${share.x}: (${share.x}, ${share.y})`
        );
    }

    const recovered = sharing.reconstruct(
        [shares[0], shares[2], shares[4]],
        3
    );

    console.log("\nRecovered secret:", recovered.toString());
    console.log("Verification:", recovered === secret);

    console.log(
        "Session information:",
        sharing.getSession("PRODUCTION-DEMO")
    );

    runTests();
}

main().catch(error => {
    console.error("Execution failed:", error.message);
    process.exitCode = 1;
});
