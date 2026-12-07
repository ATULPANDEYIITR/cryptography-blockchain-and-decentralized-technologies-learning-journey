"use strict";

/*
 * Secure Multi-Party Computation
 * Event-driven 2-of-3 Shamir sharing and Beaver multiplication.
 *
 * Runtime: Node.js 20+
 * Field: F_(2^31-1)
 *
 * Educational simulator. Not production cryptography.
 */

const crypto = require("node:crypto");
const fs = require("node:fs/promises");
const EventEmitter = require("node:events");

const PRIME = 2147483647n;
const PARTY_COUNT = 3;
const THRESHOLD = 2;

class MPCError extends Error {}
class ValidationError extends MPCError {}
class ProtocolError extends MPCError {}

const SessionState = Object.freeze({
    CREATED: "CREATED",
    SHARING: "SHARING",
    COMPUTING: "COMPUTING",
    COMPLETED: "COMPLETED",
    FAILED: "FAILED"
});

function validateField(value) {
    if (typeof value !== "bigint") {
        throw new ValidationError("Field values must be BigInt");
    }

    if (value < 0n || value >= PRIME) {
        throw new ValidationError("Value outside finite field");
    }
}

function mod(value) {
    return ((value % PRIME) + PRIME) % PRIME;
}

function add(a, b) {
    return mod(a + b);
}

function subtract(a, b) {
    return mod(a - b);
}

function multiply(a, b) {
    return mod(a * b);
}

function inverse(value) {
    value = mod(value);

    if (value === 0n) {
        throw new ValidationError("Zero has no inverse");
    }

    let exponent = PRIME - 2n;
    let result = 1n;
    let base = value;

    while (exponent > 0n) {
        if (exponent & 1n) {
            result = multiply(result, base);
        }

        base = multiply(base, base);
        exponent >>= 1n;
    }

    return result;
}

function randomFieldElement() {
    // Node's cryptographic random integer source.
    return BigInt(crypto.randomInt(0, Number(PRIME)));
}

class ShamirSharing {
    static split(secret) {
        validateField(secret);

        const coefficient = randomFieldElement();

        return Array.from(
            { length: PARTY_COUNT },
            (_, index) => {
                const x = BigInt(index + 1);

                return Object.freeze({
                    partyId: index + 1,
                    x,
                    y: add(secret, multiply(coefficient, x))
                });
            }
        );
    }

    static reconstruct(shares) {
        if (!Array.isArray(shares) || shares.length < THRESHOLD) {
            throw new ValidationError("At least two shares required");
        }

        const selected = shares.slice(0, THRESHOLD);
        const coordinates = new Set();

        for (const share of selected) {
            if (
                !share ||
                typeof share.x !== "bigint" ||
                typeof share.y !== "bigint"
            ) {
                throw new ValidationError("Malformed share");
            }

            validateField(share.y);

            if (share.x < 1n || share.x > 3n) {
                throw new ValidationError("Invalid evaluation point");
            }

            if (coordinates.has(share.x.toString())) {
                throw new ValidationError("Duplicate share coordinate");
            }

            coordinates.add(share.x.toString());
        }

        let result = 0n;

        for (let i = 0; i < selected.length; i++) {
            const current = selected[i];

            let numerator = 1n;
            let denominator = 1n;

            for (let j = 0; j < selected.length; j++) {
                if (i === j) continue;

                numerator = multiply(
                    numerator,
                    subtract(0n, selected[j].x)
                );

                denominator = multiply(
                    denominator,
                    subtract(current.x, selected[j].x)
                );
            }

            const coefficient = multiply(
                numerator,
                inverse(denominator)
            );

            result = add(
                result,
                multiply(current.y, coefficient)
            );
        }

        return result;
    }
}

class BeaverPreprocessing {
    static generate() {
        const a = randomFieldElement();
        const b = randomFieldElement();
        const c = multiply(a, b);

        return Object.freeze({
            id: crypto.randomUUID(),
            a: ShamirSharing.split(a),
            b: ShamirSharing.split(b),
            c: ShamirSharing.split(c),
            consumed: false
        });
    }
}

class MPCParty {
    constructor(id) {
        this.id = id;
        this.shares = new Map();
    }

    store(name, share) {
        if (this.shares.has(name)) {
            throw new ValidationError("Duplicate share name");
        }

        this.shares.set(name, share);
    }

    retrieve(name) {
        if (!this.shares.has(name)) {
            throw new ProtocolError(`Unknown input: ${name}`);
        }

        return this.shares.get(name);
    }
}

class MPCSession extends EventEmitter {
    constructor(sessionId) {
        super();

        if (
            typeof sessionId !== "string" ||
            sessionId.length < 1 ||
            sessionId.length > 100
        ) {
            throw new ValidationError("Invalid session identifier");
        }

        this.sessionId = sessionId;
        this.state = SessionState.CREATED;

        this.parties = Array.from(
            { length: PARTY_COUNT },
            (_, index) => new MPCParty(index + 1)
        );

        this.audit = [];
    }

    transition(nextState) {
        const allowed = {
            CREATED: ["SHARING", "FAILED"],
            SHARING: ["COMPUTING", "COMPLETED", "FAILED"],
            COMPUTING: ["SHARING", "COMPLETED", "FAILED"],
            COMPLETED: [],
            FAILED: []
        };

        if (!allowed[this.state].includes(nextState)) {
            throw new ProtocolError(
                `Invalid transition: ${this.state} -> ${nextState}`
            );
        }

        this.state = nextState;
        this.emit("stateChanged", {
            sessionId: this.sessionId,
            state: nextState
        });
    }

    record(event, details = {}) {
        const entry = Object.freeze({
            event,
            timestamp: new Date().toISOString(),
            sessionId: this.sessionId,
            ...details
        });

        this.audit.push(entry);
        this.emit("protocolEvent", entry);
    }

    async shareInput(name, value) {
        if (
            this.state !== SessionState.CREATED &&
            this.state !== SessionState.SHARING
        ) {
            throw new ProtocolError("Sharing unavailable");
        }

        if (
            typeof name !== "string" ||
            !/^[a-zA-Z][a-zA-Z0-9_]{0,49}$/.test(name)
        ) {
            throw new ValidationError("Invalid input name");
        }

        validateField(value);

        if (this.parties[0].shares.has(name)) {
            throw new ValidationError("Duplicate input");
        }

        const shares = ShamirSharing.split(value);

        for (let i = 0; i < PARTY_COUNT; i++) {
            this.parties[i].store(name, shares[i]);
        }

        if (this.state === SessionState.CREATED) {
            this.transition(SessionState.SHARING);
        }

        this.record("INPUT_SHARED", { name });
    }

    getShares(name) {
        return this.parties.map(
            party => party.retrieve(name)
        );
    }

    async secureAdd(aName, bName, outputName) {
        if (this.state !== SessionState.SHARING) {
            throw new ProtocolError("Session is not accepting computation");
        }

        const a = this.getShares(aName);
        const b = this.getShares(bName);

        if (this.parties[0].shares.has(outputName)) {
            throw new ValidationError("Output already exists");
        }

        for (let i = 0; i < PARTY_COUNT; i++) {
            this.parties[i].store(
                outputName,
                Object.freeze({
                    partyId: i + 1,
                    x: a[i].x,
                    y: add(a[i].y, b[i].y)
                })
            );
        }

        this.record("SECURE_ADDITION", { outputName });
    }

    async secureMultiply(aName, bName, outputName, triple) {
        if (this.state !== SessionState.SHARING) {
            throw new ProtocolError("Invalid computation state");
        }

        if (this.parties[0].shares.has(outputName)) {
            throw new ValidationError("Output already exists");
        }

        if (!triple || triple.consumed) {
            throw new ProtocolError("Missing or consumed Beaver triple");
        }

        this.transition(SessionState.COMPUTING);

        try {
            const x = this.getShares(aName);
            const y = this.getShares(bName);

            // Beaver triples must never be reused.
            triple.consumed = true;

            const dShares = x.map(
                (share, i) => subtract(share.y, triple.a[i].y)
            );

            const eShares = y.map(
                (share, i) => subtract(share.y, triple.b[i].y)
            );

            // Reveal only d = x-a and e = y-b.
            const d = ShamirSharing.reconstruct([
                { x: 1n, y: dShares[0] },
                { x: 2n, y: dShares[1] }
            ]);

            const e = ShamirSharing.reconstruct([
                { x: 1n, y: eShares[0] },
                { x: 2n, y: eShares[1] }
            ]);

            for (let i = 0; i < PARTY_COUNT; i++) {
                let z = add(
                    triple.c[i].y,
                    multiply(d, triple.b[i].y)
                );

                z = add(
                    z,
                    multiply(e, triple.a[i].y)
                );

                z = add(z, multiply(d, e));

                this.parties[i].store(
                    outputName,
                    Object.freeze({
                        partyId: i + 1,
                        x: BigInt(i + 1),
                        y: z
                    })
                );
            }

            this.record("BEAVER_MULTIPLICATION", {
                outputName,
                tripleId: triple.id
            });

            this.transition(SessionState.SHARING);
        } catch (error) {
            this.transition(SessionState.FAILED);
            throw error;
        }
    }

    reveal(name) {
        if (
            this.state !== SessionState.SHARING &&
            this.state !== SessionState.COMPLETED
        ) {
            throw new ProtocolError("Output unavailable");
        }

        const shares = this.getShares(name);
        const result = ShamirSharing.reconstruct(shares);

        this.record("AUTHORIZED_REVEAL", { name });

        return result;
    }

    complete() {
        if (this.state !== SessionState.SHARING) {
            throw new ProtocolError("Cannot complete session");
        }

        this.transition(SessionState.COMPLETED);
        this.record("SESSION_COMPLETED");
    }

    async exportAudit(filename) {
        const content = JSON.stringify(this.audit, null, 2);

        await fs.writeFile(
            filename,
            content,
            {
                encoding: "utf8",
                flag: "wx",
                mode: 0o600
            }
        );
    }
}

async function main() {
    const session = new MPCSession("ENTERPRISE-MPC-001");

    session.on("stateChanged", event => {
        console.log("STATE:", event.state);
    });

    session.on("protocolEvent", event => {
        console.log("EVENT:", event.event);
    });

    await session.shareInput("department_a", 1200n);
    await session.shareInput("department_b", 800n);

    await session.secureAdd(
        "department_a",
        "department_b",
        "combined"
    );

    const addition = session.reveal("combined");

    const triple = BeaverPreprocessing.generate();

    await session.secureMultiply(
        "department_a",
        "department_b",
        "product",
        triple
    );

    const multiplication = session.reveal("product");

    session.complete();

    if (addition !== 2000n || multiplication !== 960000n) {
        throw new Error("MPC verification failed");
    }

    console.log("Addition:", addition.toString());
    console.log("Multiplication:", multiplication.toString());
    console.log("Final state:", session.state);

    console.log(
        "Audit events:",
        session.audit.length
    );

    // Reusing preprocessing material must be rejected.
    if (!triple.consumed) {
        throw new Error("Triple lifecycle verification failed");
    }

    console.log("All MPC checks passed.");
}

main().catch(error => {
    console.error("MPC FAILURE:", error.message);
    process.exitCode = 1;
});
