"use strict";

/*
 * Secure Communication: Event-Driven Protocol Engine
 *
 * Implements:
 * - HMAC-SHA256 authentication
 * - Session-based communication
 * - AES-256-GCM authenticated encryption
 * - Nonce management
 * - Replay protection
 * - Asynchronous message processing
 * - Key rotation
 * - Session revocation
 * - Event-driven security auditing
 *
 * Runtime: Node.js 20+
 */

const crypto = require("node:crypto");
const { EventEmitter } = require("node:events");

const MAX_MESSAGE_SIZE = 16384;
const SESSION_LIFETIME = 3600000;

class SecurityError extends Error {
    constructor(message) {
        super(message);
        this.name = "SecurityError";
    }
}

class ReplayError extends SecurityError {
    constructor(message) {
        super(message);
        this.name = "ReplayError";
    }
}

class ValidationError extends SecurityError {
    constructor(message) {
        super(message);
        this.name = "ValidationError";
    }
}

class SecureSession {
    constructor(id, sender, recipient, key) {
        this.id = id;
        this.sender = sender;
        this.recipient = recipient;
        this.key = key;
        this.keyVersion = 1;
        this.sendSequence = 0;
        this.receivedSequences = new Set();
        this.createdAt = Date.now();
        this.active = true;
    }
}

class SecureCommunication extends EventEmitter {
    constructor(masterKey) {
        super();

        if (!Buffer.isBuffer(masterKey) || masterKey.length < 32) {
            throw new ValidationError(
                "Master key must contain at least 32 bytes."
            );
        }

        this.masterKey = Buffer.from(masterKey);
        this.sessions = new Map();
        this.audit = [];
    }

    deriveKey(sessionId, version) {
        return Buffer.from(
            crypto.hkdfSync(
                "sha256",
                this.masterKey,
                Buffer.from(sessionId),
                Buffer.from(`secure-channel:${version}`),
                32
            )
        );
    }

    createSession(sender, recipient) {
        if (
            typeof sender !== "string" ||
            typeof recipient !== "string" ||
            !sender.trim() ||
            !recipient.trim() ||
            sender === recipient
        ) {
            throw new ValidationError("Invalid endpoints.");
        }

        const id = crypto.randomUUID();

        const session = new SecureSession(
            id,
            sender,
            recipient,
            this.deriveKey(id, 1)
        );

        this.sessions.set(id, session);

        this.record("SESSION_CREATED", id);

        return id;
    }

    getSession(id) {
        const session = this.sessions.get(id);

        if (!session || !session.active) {
            throw new SecurityError("Session unavailable.");
        }

        if (Date.now() - session.createdAt > SESSION_LIFETIME) {
            session.active = false;
            throw new SecurityError("Session expired.");
        }

        return session;
    }

    validatePayload(payload) {
        if (typeof payload !== "string") {
            throw new ValidationError("Payload must be a string.");
        }

        if (Buffer.byteLength(payload, "utf8") > MAX_MESSAGE_SIZE) {
            throw new ValidationError("Message exceeds size limit.");
        }
    }

    canonicalize(header) {
        return Buffer.from(JSON.stringify({
            sessionId: header.sessionId,
            sequence: header.sequence,
            sender: header.sender,
            recipient: header.recipient,
            timestamp: header.timestamp,
            keyVersion: header.keyVersion
        }));
    }

    async send(sessionId, payload) {
        const session = this.getSession(sessionId);

        this.validatePayload(payload);

        const sequence = ++session.sendSequence;

        // Each AES-GCM message receives a unique nonce.
        const nonce = crypto.randomBytes(12);

        const header = {
            sessionId,
            sequence,
            sender: session.sender,
            recipient: session.recipient,
            timestamp: Date.now(),
            keyVersion: session.keyVersion
        };

        const cipher = crypto.createCipheriv(
            "aes-256-gcm",
            session.key,
            nonce
        );

        // Authenticate routing metadata as associated data.
        cipher.setAAD(this.canonicalize(header));

        const ciphertext = Buffer.concat([
            cipher.update(payload, "utf8"),
            cipher.final()
        ]);

        const tag = cipher.getAuthTag();

        const envelope = Object.freeze({
            ...header,
            nonce: nonce.toString("base64"),
            ciphertext: ciphertext.toString("base64"),
            tag: tag.toString("base64")
        });

        this.emit("message:sent", {
            sessionId,
            sequence
        });

        return envelope;
    }

    async receive(envelope, recipient) {
        if (!envelope || typeof envelope !== "object") {
            throw new ValidationError("Invalid envelope.");
        }

        const session = this.getSession(envelope.sessionId);

        if (envelope.sender !== session.sender ||
            envelope.recipient !== session.recipient ||
            recipient !== session.recipient) {
            throw new SecurityError("Endpoint authentication failed.");
        }

        if (envelope.keyVersion !== session.keyVersion) {
            throw new SecurityError("Unexpected key version.");
        }

        if (
            !Number.isSafeInteger(envelope.sequence) ||
            envelope.sequence < 1 ||
            session.receivedSequences.has(envelope.sequence)
        ) {
            throw new ReplayError("Duplicate or invalid sequence.");
        }

        if (
            !Number.isFinite(envelope.timestamp) ||
            Math.abs(Date.now() - envelope.timestamp) > 300000
        ) {
            throw new SecurityError("Message expired.");
        }

        const encodedFields = [
            envelope.nonce,
            envelope.ciphertext,
            envelope.tag
        ];

        if (!encodedFields.every(
            value => typeof value === "string" &&
                /^[A-Za-z0-9+/]*={0,2}$/.test(value)
        )) {
            throw new ValidationError("Invalid binary encoding.");
        }

        const nonce = Buffer.from(envelope.nonce, "base64");
        const ciphertext = Buffer.from(envelope.ciphertext, "base64");
        const tag = Buffer.from(envelope.tag, "base64");

        if (
            nonce.length !== 12 ||
            tag.length !== 16 ||
            ciphertext.length > MAX_MESSAGE_SIZE
        ) {
            throw new ValidationError("Invalid cryptographic parameters.");
        }

        const header = {
            sessionId: envelope.sessionId,
            sequence: envelope.sequence,
            sender: envelope.sender,
            recipient: envelope.recipient,
            timestamp: envelope.timestamp,
            keyVersion: envelope.keyVersion
        };

        const decipher = crypto.createDecipheriv(
            "aes-256-gcm",
            session.key,
            nonce
        );

        decipher.setAAD(this.canonicalize(header));
        decipher.setAuthTag(tag);

        let plaintext;

        try {
            plaintext = Buffer.concat([
                decipher.update(ciphertext),
                decipher.final()
            ]);
        } catch {
            this.record("AUTHENTICATION_FAILED", session.id);
            throw new SecurityError("Message authentication failed.");
        }

        // Replay state changes only after successful authentication.
        if (session.receivedSequences.has(envelope.sequence)) {
            throw new ReplayError("Message already processed.");
        }

        if (session.receivedSequences.size >= 10000) {
            throw new SecurityError("Replay cache limit reached.");
        }

        session.receivedSequences.add(envelope.sequence);

        this.record("MESSAGE_ACCEPTED", session.id);

        this.emit("message:received", {
            sessionId: session.id,
            sequence: envelope.sequence
        });

        return plaintext.toString("utf8");
    }

    rotateKey(sessionId) {
        const session = this.getSession(sessionId);

        session.keyVersion += 1;
        session.key = this.deriveKey(
            session.id,
            session.keyVersion
        );

        session.sendSequence = 0;
        session.receivedSequences.clear();

        this.record("KEY_ROTATED", sessionId);

        this.emit("key:rotated", {
            sessionId,
            version: session.keyVersion
        });
    }

    revokeSession(sessionId) {
        const session = this.getSession(sessionId);

        session.active = false;
        session.key.fill(0);

        this.record("SESSION_REVOKED", sessionId);

        this.emit("session:revoked", sessionId);
    }

    record(event, sessionId) {
        const entry = {
            event,
            sessionId,
            timestamp: new Date().toISOString()
        };

        this.audit.push(entry);
        this.emit("security:event", entry);
    }
}

async function main() {
    const masterKey = crypto.randomBytes(32);

    const communication = new SecureCommunication(masterKey);

    communication.on("security:event", event => {
        console.log("[AUDIT]", event.event);
    });

    communication.on("message:received", event => {
        console.log("[EVENT] Message received:", event.sequence);
    });

    const sessionId = communication.createSession(
        "payment-service",
        "settlement-service"
    );

    const envelope = await communication.send(
        sessionId,
        "TRANSFER:TX-1042:5000"
    );

    const plaintext = await communication.receive(
        envelope,
        "settlement-service"
    );

    console.log("Decrypted message:", plaintext);

    try {
        await communication.receive(
            envelope,
            "settlement-service"
        );
    } catch (error) {
        console.log("[PASS] Replay rejected:", error.message);
    }

    communication.rotateKey(sessionId);

    const nextEnvelope = await communication.send(
        sessionId,
        "ROTATED-KEY-MESSAGE"
    );

    console.log(
        "After rotation:",
        await communication.receive(
            nextEnvelope,
            "settlement-service"
        )
    );

    communication.revokeSession(sessionId);

    try {
        await communication.send(sessionId, "Unauthorized");
    } catch (error) {
        console.log("[PASS] Revocation enforced:", error.message);
    }

    masterKey.fill(0);
}

main().catch(error => {
    console.error("Protocol failure:", error.message);
    process.exitCode = 1;
});
