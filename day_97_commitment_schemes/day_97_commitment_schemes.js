"use strict";

/*
 * Commitment Schemes
 * Event-driven commit-reveal protocol using Node.js crypto.
 *
 * Canonical format:
 * CS1 || LEN(context) || context ||
 * LEN(message) || message || LEN(nonce) || nonce
 *
 * All lengths are unsigned 32-bit big-endian integers.
 */

const crypto = require("node:crypto");
const fs = require("node:fs/promises");
const path = require("node:path");
const EventEmitter = require("node:events");

const NONCE_SIZE = 32;
const MAX_FIELD_SIZE = 1_000_000;

const State = Object.freeze({
    COMMITTED: "COMMITTED",
    REVEALED: "REVEALED",
    EXPIRED: "EXPIRED"
});

class CommitmentError extends Error {}
class ValidationError extends CommitmentError {}
class InvalidStateError extends CommitmentError {}
class VerificationError extends CommitmentError {}

function encodeField(value) {
    if (!Buffer.isBuffer(value)) {
        throw new ValidationError("Field must be a Buffer.");
    }

    if (value.length > MAX_FIELD_SIZE) {
        throw new ValidationError("Field exceeds maximum size.");
    }

    const length = Buffer.alloc(4);
    length.writeUInt32BE(value.length);

    return Buffer.concat([length, value]);
}

function canonicalEncode(context, message, nonce) {
    if (typeof context !== "string" || context.trim() === "") {
        throw new ValidationError("Context cannot be empty.");
    }

    if (typeof message !== "string") {
        throw new ValidationError("Message must be a string.");
    }

    if (!Buffer.isBuffer(nonce) || nonce.length !== NONCE_SIZE) {
        throw new ValidationError("Nonce must contain 32 bytes.");
    }

    return Buffer.concat([
        Buffer.from("CS1", "ascii"),
        encodeField(Buffer.from(context, "utf8")),
        encodeField(Buffer.from(message, "utf8")),
        encodeField(nonce)
    ]);
}

function calculateCommitment(context, message, nonce) {
    const payload = canonicalEncode(context, message, nonce);

    return crypto
        .createHash("sha256")
        .update(payload)
        .digest("hex");
}

function secureEqual(first, second) {
    const a = Buffer.from(first, "hex");
    const b = Buffer.from(second, "hex");

    if (a.length !== b.length) {
        return false;
    }

    return crypto.timingSafeEqual(a, b);
}

class CommitmentManager extends EventEmitter {
    #records = new Map();

    createCommitment(context, message, ttlMilliseconds = 3600000) {
        if (typeof message !== "string") {
            throw new ValidationError("Message must be a string.");
        }

        if (
            ttlMilliseconds !== null &&
            (!Number.isSafeInteger(ttlMilliseconds) ||
                ttlMilliseconds <= 0)
        ) {
            throw new ValidationError("TTL must be positive.");
        }

        const nonce = crypto.randomBytes(NONCE_SIZE);

        const commitment = calculateCommitment(
            context,
            message,
            nonce
        );

        const id = crypto.randomUUID();
        const now = Date.now();

        const record = {
            id,
            context,
            commitment,
            state: State.COMMITTED,
            createdAt: now,
            expiresAt:
                ttlMilliseconds === null
                    ? null
                    : now + ttlMilliseconds,
            revealedMessage: null
        };

        this.#records.set(id, record);

        this.emit("committed", {
            id,
            commitment,
            timestamp: now
        });

        // Keep the nonce secret until the reveal phase.
        return Object.freeze({
            id,
            commitment,
            nonce: nonce.toString("hex")
        });
    }

    getRecord(id) {
        const record = this.#records.get(id);

        if (!record) {
            throw new ValidationError("Unknown commitment.");
        }

        return record;
    }

    #checkExpiry(record) {
        if (
            record.expiresAt !== null &&
            Date.now() > record.expiresAt
        ) {
            record.state = State.EXPIRED;

            this.emit("expired", {
                id: record.id
            });

            throw new InvalidStateError("Commitment expired.");
        }
    }

    verify(id, message, nonceHex) {
        const record = this.getRecord(id);

        try {
            if (
                typeof nonceHex !== "string" ||
                !/^[0-9a-fA-F]{64}$/.test(nonceHex)
            ) {
                return false;
            }

            const nonce = Buffer.from(nonceHex, "hex");

            const calculated = calculateCommitment(
                record.context,
                message,
                nonce
            );

            return secureEqual(calculated, record.commitment);
        } catch {
            return false;
        }
    }

    reveal(id, message, nonceHex) {
        const record = this.getRecord(id);

        if (record.state !== State.COMMITTED) {
            throw new InvalidStateError(
                "Only committed records can be revealed."
            );
        }

        this.#checkExpiry(record);

        if (!this.verify(id, message, nonceHex)) {
            throw new VerificationError(
                "Reveal does not match the commitment."
            );
        }

        record.revealedMessage = message;
        record.state = State.REVEALED;

        const result = Object.freeze({
            id,
            message,
            commitment: record.commitment,
            valid: true
        });

        this.emit("revealed", result);

        return result;
    }

    synchronizeBaseState(id, expectedState) {
        const record = this.getRecord(id);

        return Object.freeze({
            id,
            expectedState,
            actualState: record.state,
            synchronized: record.state === expectedState
        });
    }

    expirePending() {
        const now = Date.now();
        let count = 0;

        for (const record of this.#records.values()) {
            if (
                record.state === State.COMMITTED &&
                record.expiresAt !== null &&
                now > record.expiresAt
            ) {
                record.state = State.EXPIRED;
                count++;

                this.emit("expired", { id: record.id });
            }
        }

        return count;
    }

    getStatus(id) {
        return this.getRecord(id).state;
    }

    getPublicRecords() {
        return Array.from(this.#records.values()).map(record => ({
            id: record.id,
            context: record.context,
            commitment: record.commitment,
            state: record.state,
            createdAt: record.createdAt,
            expiresAt: record.expiresAt
        }));
    }

    async save(filename) {
        const destination = path.resolve(filename);
        const temporary = `${destination}.tmp`;

        const content = JSON.stringify(
            this.getPublicRecords(),
            null,
            2
        );

        try {
            await fs.writeFile(temporary, content, {
                encoding: "utf8",
                mode: 0o600
            });

            await fs.rename(temporary, destination);
        } catch (error) {
            await fs.rm(temporary, { force: true }).catch(() => {});
            throw new CommitmentError(
                `Persistence failure: ${error.message}`
            );
        }
    }
}

async function runDemonstration() {
    const manager = new CommitmentManager();

    manager.on("committed", event => {
        console.log("Commit event:", event.id);
    });

    manager.on("revealed", event => {
        console.log("Reveal event:", event.id, event.valid);
    });

    manager.on("expired", event => {
        console.log("Expired:", event.id);
    });

    const secret = manager.createCommitment(
        "auction-session-2026",
        "BID:75000"
    );

    console.log("\nCommit phase");
    console.log("ID:", secret.id);
    console.log("Digest:", secret.commitment);

    console.log("\nReveal phase");

    const result = manager.reveal(
        secret.id,
        "BID:75000",
        secret.nonce
    );

    console.log("Verified:", result.valid);
    console.log("State:", manager.getStatus(secret.id));

    console.log("\nNegative verification tests");

    console.assert(
        !manager.verify(secret.id, "BID:90000", secret.nonce),
        "Modified message must fail."
    );

    console.assert(
        !manager.verify(secret.id, "BID:75000", "00".repeat(32)),
        "Modified nonce must fail."
    );

    const contextA = calculateCommitment(
        "auction",
        "BID:100",
        Buffer.alloc(32, 1)
    );

    const contextB = calculateCommitment(
        "election",
        "BID:100",
        Buffer.alloc(32, 1)
    );

    console.assert(contextA !== contextB);

    try {
        manager.reveal(secret.id, "BID:75000", secret.nonce);
    } catch (error) {
        console.log("Repeated reveal rejected:", error.message);
    }

    await manager.save("./commitment_records.json");

    console.log("\nPersisted public records.");
}

if (require.main === module) {
    runDemonstration().catch(error => {
        console.error("Protocol failure:", error.message);
        process.exitCode = 1;
    });
}

module.exports = {
    CommitmentManager,
    calculateCommitment,
    canonicalEncode,
    State
};
