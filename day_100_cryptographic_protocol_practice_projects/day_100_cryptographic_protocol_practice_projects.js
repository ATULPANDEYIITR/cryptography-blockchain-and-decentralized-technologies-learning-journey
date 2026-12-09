"use strict";

/*
 * Cryptographic Protocols Practice Project
 *
 * Node.js implementation of:
 * - PSK-based authenticated handshake
 * - HKDF-SHA256 session-key derivation
 * - Mutual key confirmation
 * - Replay detection
 * - Authenticated message records
 * - Event-driven protocol monitoring
 *
 * Requires Node.js 18 or later.
 *
 * This educational protocol provides authentication and integrity,
 * not confidentiality. Use TLS or a reviewed secure transport protocol
 * for production network communication.
 */

const crypto = require("node:crypto");
const { EventEmitter } = require("node:events");

const PROTOCOL = "CPPP-PSK-1";
const NONCE_LENGTH = 32;
const KEY_LENGTH = 32;
const MAX_RECORD_SIZE = 65536;

class ProtocolError extends Error {}
class AuthenticationError extends ProtocolError {}
class ReplayError extends ProtocolError {}
class StateError extends ProtocolError {}
class ValidationError extends ProtocolError {}

const State = Object.freeze({
    NEW: "NEW",
    NEGOTIATING: "NEGOTIATING",
    ESTABLISHED: "ESTABLISHED",
    FAILED: "FAILED",
    CLOSED: "CLOSED"
});

function validateIdentifier(value) {
    if (
        typeof value !== "string" ||
        value.length < 1 ||
        value.length > 128 ||
        !/^[A-Za-z0-9_.-]+$/.test(value)
    ) {
        throw new ValidationError("Invalid protocol identifier.");
    }

    return value;
}

function validateBuffer(value, name, min = 1, max = Infinity) {
    if (
        !Buffer.isBuffer(value) ||
        value.length < min ||
        value.length > max
    ) {
        throw new ValidationError(`Invalid ${name}.`);
    }
}

function canonicalSerialize(value) {
    return Buffer.from(JSON.stringify(value), "utf8");
}

function sha256(data) {
    return crypto.createHash("sha256").update(data).digest();
}

function hmac(key, data) {
    return crypto.createHmac("sha256", key).update(data).digest();
}

function hkdf(key, salt, info) {
    validateBuffer(key, "input key", 1);

    return Buffer.from(
        crypto.hkdfSync("sha256", key, salt, info, KEY_LENGTH)
    );
}

function constantTimeEqual(left, right) {
    return (
        Buffer.isBuffer(left) &&
        Buffer.isBuffer(right) &&
        left.length === right.length &&
        crypto.timingSafeEqual(left, right)
    );
}

class EventJournal extends EventEmitter {
    constructor(maxEvents = 10000) {
        super();

        if (!Number.isInteger(maxEvents) || maxEvents < 1) {
            throw new ValidationError("Invalid event capacity.");
        }

        this.maxEvents = maxEvents;
        this.events = [];
    }

    publish(type, sessionId, details = {}) {
        const event = Object.freeze({
            type,
            sessionId,
            timestamp: new Date().toISOString(),
            details: Object.freeze({ ...details })
        });

        this.events.push(event);

        if (this.events.length > this.maxEvents) {
            this.events.shift();
        }

        this.emit(type, event);

        return event;
    }

    count(type) {
        return this.events.filter(event => event.type === type).length;
    }
}

class ReplayRegistry {
    constructor(capacity = 10000) {
        this.capacity = capacity;
        this.usedNonces = new Map();
    }

    register(nonce) {
        validateBuffer(nonce, "nonce", NONCE_LENGTH, NONCE_LENGTH);

        const fingerprint = sha256(nonce).toString("hex");

        if (this.usedNonces.has(fingerprint)) {
            throw new ReplayError("Previously used nonce detected.");
        }

        this.usedNonces.set(fingerprint, Date.now());

        if (this.usedNonces.size > this.capacity) {
            const oldest = this.usedNonces.keys().next().value;
            this.usedNonces.delete(oldest);
        }
    }
}

class ProtocolSession {
    constructor(id, clientId, serverId, key, transcriptHash) {
        this.id = id;
        this.clientId = clientId;
        this.serverId = serverId;

        this.state = State.NEGOTIATING;
        this.key = Buffer.from(key);
        this.transcriptHash = Buffer.from(transcriptHash);

        this.sendSequence = 0n;
        this.receiveSequence = 0n;
    }

    establish() {
        if (this.state !== State.NEGOTIATING) {
            throw new StateError("Invalid establishment transition.");
        }

        this.state = State.ESTABLISHED;
    }

    fail() {
        this.state = State.FAILED;
        this.key.fill(0);
    }

    close() {
        if (this.state !== State.ESTABLISHED) {
            throw new StateError("Only established sessions can close.");
        }

        this.key.fill(0);
        this.state = State.CLOSED;
    }
}

class ProtocolClient {
    constructor(id, psk) {
        this.id = validateIdentifier(id);
        validateBuffer(psk, "PSK", 32);

        this.psk = Buffer.from(psk);
    }

    createHello() {
        return Object.freeze({
            type: "CLIENT_HELLO",
            protocol: PROTOCOL,
            clientId: this.id,
            clientNonce: crypto.randomBytes(NONCE_LENGTH)
        });
    }

    deriveKey(clientHello, serverHello) {
        const salt = Buffer.concat([
            clientHello.clientNonce,
            serverHello.serverNonce
        ]);

        const info = Buffer.from(
            `${PROTOCOL}|${this.id}|${serverHello.serverId}`
        );

        return hkdf(this.psk, salt, info);
    }

    finished(key, transcriptHash, role) {
        const label = Buffer.from(
            `${PROTOCOL}|finished|${role}|`
        );

        return hmac(key, Buffer.concat([label, transcriptHash]));
    }

    verifyServer(session, suppliedTag) {
        if (session.state !== State.ESTABLISHED) {
            throw new StateError("Session is not established.");
        }

        const expected = this.finished(
            session.key,
            session.transcriptHash,
            "server"
        );

        if (!constantTimeEqual(expected, suppliedTag)) {
            session.fail();
            throw new AuthenticationError("Server authentication failed.");
        }

        return true;
    }
}

class ProtocolServer {
    constructor(id, credentials, options = {}) {
        this.id = validateIdentifier(id);

        if (!(credentials instanceof Map) || credentials.size === 0) {
            throw new ValidationError("Credentials must be a nonempty Map.");
        }

        this.credentials = new Map();

        for (const [clientId, key] of credentials.entries()) {
            validateIdentifier(clientId);
            validateBuffer(key, "credential", 32);

            this.credentials.set(clientId, Buffer.from(key));
        }

        this.replayRegistry = new ReplayRegistry(
            options.replayCapacity ?? 10000
        );

        this.journal = new EventJournal();

        this.sessions = new Map();
    }

    acceptHello(hello) {
        if (
            !hello ||
            hello.type !== "CLIENT_HELLO" ||
            hello.protocol !== PROTOCOL
        ) {
            throw new ValidationError("Unsupported handshake message.");
        }

        validateIdentifier(hello.clientId);
        validateBuffer(
            hello.clientNonce,
            "client nonce",
            NONCE_LENGTH,
            NONCE_LENGTH
        );

        const psk = this.credentials.get(hello.clientId);

        if (!psk) {
            throw new AuthenticationError("Unknown client.");
        }

        this.replayRegistry.register(hello.clientNonce);

        const serverHello = Object.freeze({
            type: "SERVER_HELLO",
            protocol: PROTOCOL,
            serverId: this.id,
            serverNonce: crypto.randomBytes(NONCE_LENGTH)
        });

        const transcript = Buffer.concat([
            canonicalSerialize({
                type: hello.type,
                protocol: hello.protocol,
                clientId: hello.clientId,
                clientNonce: hello.clientNonce.toString("hex")
            }),
            canonicalSerialize({
                type: serverHello.type,
                protocol: serverHello.protocol,
                serverId: serverHello.serverId,
                serverNonce: serverHello.serverNonce.toString("hex")
            })
        ]);

        const salt = Buffer.concat([
            hello.clientNonce,
            serverHello.serverNonce
        ]);

        const info = Buffer.from(
            `${PROTOCOL}|${hello.clientId}|${this.id}`
        );

        const key = hkdf(psk, salt, info);
        const transcriptHash = sha256(transcript);

        const sessionId = crypto.randomUUID();

        const session = new ProtocolSession(
            sessionId,
            hello.clientId,
            this.id,
            key,
            transcriptHash
        );

        this.sessions.set(sessionId, session);

        const expectedClientFinished = hmac(
            key,
            Buffer.concat([
                Buffer.from(`${PROTOCOL}|finished|client|`),
                transcriptHash
            ])
        );

        this.journal.publish(
            "handshake.started",
            sessionId,
            { clientId: hello.clientId }
        );

        return {
            session,
            serverHello,
            expectedClientFinished
        };
    }

    verifyClient(session, suppliedTag) {
        if (session.state !== State.NEGOTIATING) {
            throw new StateError("Session is not negotiating.");
        }

        const expected = hmac(
            session.key,
            Buffer.concat([
                Buffer.from(`${PROTOCOL}|finished|client|`),
                session.transcriptHash
            ])
        );

        if (!constantTimeEqual(expected, suppliedTag)) {
            session.fail();

            this.journal.publish(
                "handshake.failed",
                session.id
            );

            throw new AuthenticationError(
                "Client key confirmation failed."
            );
        }

        const serverFinished = hmac(
            session.key,
            Buffer.concat([
                Buffer.from(`${PROTOCOL}|finished|server|`),
                session.transcriptHash
            ])
        );

        session.establish();

        this.journal.publish(
            "handshake.established",
            session.id
        );

        return serverFinished;
    }
}

class RecordChannel {
    constructor(session) {
        if (session.state !== State.ESTABLISHED) {
            throw new StateError("Session must be established.");
        }

        this.session = session;
    }

    static encodeSequence(sequence) {
        const result = Buffer.alloc(8);
        result.writeBigUInt64BE(sequence);
        return result;
    }

    createRecord(payload) {
        if (this.session.state !== State.ESTABLISHED) {
            throw new StateError("Session is not established.");
        }

        validateBuffer(payload, "payload", 1, MAX_RECORD_SIZE);

        const sequence = this.session.sendSequence;

        if (sequence > 0xffffffffffffffffn) {
            throw new StateError("Sequence number exhausted.");
        }

        const id = Buffer.from(this.session.id, "utf8");
        const length = Buffer.alloc(4);
        length.writeUInt32BE(payload.length);

        const authenticatedData = Buffer.concat([
            id,
            RecordChannel.encodeSequence(sequence),
            length,
            payload
        ]);

        const tag = hmac(
            this.session.key,
            Buffer.concat([
                Buffer.from("record|"),
                authenticatedData
            ])
        );

        this.session.sendSequence++;

        return Object.freeze({
            sessionId: this.session.id,
            sequence,
            payload: Buffer.from(payload),
            tag
        });
    }

    verifyRecord(record) {
        if (this.session.state !== State.ESTABLISHED) {
            throw new StateError("Session is not established.");
        }

        if (
            !record ||
            record.sessionId !== this.session.id ||
            typeof record.sequence !== "bigint"
        ) {
            throw new ValidationError("Malformed record.");
        }

        validateBuffer(record.payload, "record payload", 1, MAX_RECORD_SIZE);
        validateBuffer(record.tag, "record tag", 32, 32);

        if (record.sequence !== this.session.receiveSequence) {
            throw new ReplayError("Unexpected record sequence.");
        }

        const id = Buffer.from(record.sessionId, "utf8");
        const length = Buffer.alloc(4);
        length.writeUInt32BE(record.payload.length);

        const authenticatedData = Buffer.concat([
            id,
            RecordChannel.encodeSequence(record.sequence),
            length,
            record.payload
        ]);

        const expected = hmac(
            this.session.key,
            Buffer.concat([
                Buffer.from("record|"),
                authenticatedData
            ])
        );

        if (!constantTimeEqual(expected, record.tag)) {
            throw new AuthenticationError("Record integrity failure.");
        }

        this.session.receiveSequence++;

        return Buffer.from(record.payload);
    }
}

async function executeHandshake(client, server) {
    // Promise-based workflow allows transport adapters to be introduced.
    const hello = client.createHello();

    const {
        session,
        serverHello
    } = await Promise.resolve(server.acceptHello(hello));

    const key = client.deriveKey(hello, serverHello);

    const transcript = Buffer.concat([
        canonicalSerialize({
            type: hello.type,
            protocol: hello.protocol,
            clientId: hello.clientId,
            clientNonce: hello.clientNonce.toString("hex")
        }),
        canonicalSerialize({
            type: serverHello.type,
            protocol: serverHello.protocol,
            serverId: serverHello.serverId,
            serverNonce: serverHello.serverNonce.toString("hex")
        })
    ]);

    const transcriptHash = sha256(transcript);

    const clientFinished = client.finished(
        key,
        transcriptHash,
        "client"
    );

    const serverFinished = await Promise.resolve(
        server.verifyClient(session, clientFinished)
    );

    const clientSession = new ProtocolSession(
        session.id,
        client.id,
        server.id,
        key,
        transcriptHash
    );

    clientSession.establish();

    client.verifyServer(clientSession, serverFinished);

    if (!constantTimeEqual(clientSession.key, session.key)) {
        throw new AuthenticationError("Session keys differ.");
    }

    return { clientSession, serverSession: session };
}

async function main() {
    const psk = crypto.randomBytes(32);

    const client = new ProtocolClient("service-client", psk);

    const server = new ProtocolServer(
        "service-server",
        new Map([["service-client", psk]])
    );

    server.journal.on("handshake.established", event => {
        process.stdout.write(
            `Event: ${event.type}, session=${event.sessionId}\n`
        );
    });

    const { clientSession, serverSession } =
        await executeHandshake(client, server);

    console.log("Mutual authentication successful.");
    console.log("Session state:", clientSession.state);

    const sender = new RecordChannel(clientSession);
    const receiver = new RecordChannel(serverSession);

    const record = sender.createRecord(
        Buffer.from("Authenticated protocol message")
    );

    const payload = receiver.verifyRecord(record);

    console.log("Received:", payload.toString());

    try {
        receiver.verifyRecord(record);
    } catch (error) {
        console.log("Replay detection:", error.message);
    }

    console.log("Audit events:", server.journal.events.length);

    clientSession.close();
    serverSession.close();

    console.log("Both sessions closed.");
}

async function runTests() {
    const assert = require("node:assert/strict");

    const psk = Buffer.alloc(32, 7);

    const client = new ProtocolClient("test-client", psk);

    const server = new ProtocolServer(
        "test-server",
        new Map([["test-client", psk]])
    );

    const { clientSession, serverSession } =
        await executeHandshake(client, server);

    const sender = new RecordChannel(clientSession);
    const receiver = new RecordChannel(serverSession);

    const record = sender.createRecord(Buffer.from("test"));

    assert.equal(receiver.verifyRecord(record).toString(), "test");

    assert.throws(
        () => receiver.verifyRecord(record),
        ReplayError
    );

    const session2 = await executeHandshake(
        new ProtocolClient("test-client", psk),
        server
    );

    const sender2 = new RecordChannel(session2.clientSession);
    const receiver2 = new RecordChannel(session2.serverSession);

    const modified = sender2.createRecord(Buffer.from("original"));

    const tampered = {
        ...modified,
        payload: Buffer.from("modified")
    };

    assert.throws(
        () => receiver2.verifyRecord(tampered),
        AuthenticationError
    );

    assert.throws(
        () => new ProtocolClient("invalid id!", psk),
        ValidationError
    );

    assert.equal(
        hkdf(psk, Buffer.alloc(32), Buffer.from("test")).length,
        KEY_LENGTH
    );

    console.log("All JavaScript protocol tests passed.");
}

main()
    .then(runTests)
    .catch(error => {
        console.error("Protocol failure:", error.message);
        process.exitCode = 1;
    });
