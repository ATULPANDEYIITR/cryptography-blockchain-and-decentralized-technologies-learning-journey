"use strict";

/*
 * Privacy-Preserving Protocols
 *
 * Event-driven secure aggregation workflow with:
 * - Explicit consent
 * - Pseudonymous participant identifiers
 * - Contribution clipping
 * - Cohort thresholds
 * - Additive pairwise masking simulation
 * - Differential privacy
 * - Privacy budget accounting
 * - Immutable release records
 *
 * Educational simulation, not a production cryptographic protocol.
 */

const crypto = require("node:crypto");
const { EventEmitter } = require("node:events");

const PRIME = (1n << 61n) - 1n;

class ProtocolError extends Error {}
class ConsentError extends ProtocolError {}
class BudgetError extends ProtocolError {}
class CohortError extends ProtocolError {}
class StateError extends ProtocolError {}

const State = Object.freeze({
    CREATED: "CREATED",
    COLLECTING: "COLLECTING",
    AGGREGATED: "AGGREGATED",
    RELEASED: "RELEASED",
    ABORTED: "ABORTED"
});

function assertFinite(value, field) {
    if (typeof value !== "number" || !Number.isFinite(value)) {
        throw new TypeError(`${field} must be a finite number`);
    }
}

class Policy {
    constructor({
        minimumParticipants = 3,
        clippingBound = 10,
        epsilon = 0.5,
        delta = 0,
        maximumBudget = 2
    } = {}) {
        if (!Number.isInteger(minimumParticipants) ||
            minimumParticipants < 2) {
            throw new RangeError("Invalid minimum participant count");
        }

        assertFinite(clippingBound, "clippingBound");
        assertFinite(epsilon, "epsilon");
        assertFinite(delta, "delta");
        assertFinite(maximumBudget, "maximumBudget");

        if (clippingBound <= 0 || epsilon <= 0 ||
            delta < 0 || delta >= 1 ||
            maximumBudget < epsilon) {
            throw new RangeError("Invalid privacy policy");
        }

        Object.assign(this, {
            minimumParticipants,
            clippingBound,
            epsilon,
            delta,
            maximumBudget
        });

        Object.freeze(this);
    }
}

class PrivacyBudget {
    #maximum;
    #spent = 0;
    #records = [];

    constructor(maximum) {
        this.#maximum = maximum;
    }

    reserve(epsilon) {
        if (epsilon <= 0 ||
            this.#spent + epsilon > this.#maximum + 1e-12) {
            throw new BudgetError("Privacy budget exhausted");
        }

        this.#spent += epsilon;
    }

    rollback(epsilon) {
        this.#spent = Math.max(0, this.#spent - epsilon);
    }

    record(release) {
        this.#records.push(Object.freeze({ ...release }));
    }

    get remaining() {
        return this.#maximum - this.#spent;
    }

    get history() {
        return this.#records.map(record => ({ ...record }));
    }
}

class PseudonymService {
    #secret;

    constructor(secret = crypto.randomBytes(32)) {
        if (!Buffer.isBuffer(secret) || secret.length < 32) {
            throw new TypeError("A secret of at least 32 bytes is required");
        }
        this.#secret = Buffer.from(secret);
    }

    identify(identity) {
        if (typeof identity !== "string" ||
            identity.length === 0 || identity.length > 256) {
            throw new TypeError("Invalid identity");
        }

        return crypto
            .createHmac("sha256", this.#secret)
            .update(identity, "utf8")
            .digest("hex");
    }
}

class SecureAggregator {
    static encode(value) {
        assertFinite(value, "contribution");

        const scaled = BigInt(Math.round(value * 1000));

        if (scaled <= -PRIME / 4n || scaled >= PRIME / 4n) {
            throw new RangeError("Contribution exceeds field range");
        }

        return ((scaled % PRIME) + PRIME) % PRIME;
    }

    static randomMask() {
        const bytes = crypto.randomBytes(8);
        return bytes.readBigUInt64BE() % PRIME;
    }

    static aggregate(values) {
        if (!Array.isArray(values) || values.length < 2) {
            throw new CohortError("At least two contributions required");
        }

        const masked = values.map(SecureAggregator.encode);

        for (let i = 0; i < masked.length; i++) {
            for (let j = i + 1; j < masked.length; j++) {
                const mask = SecureAggregator.randomMask();

                masked[i] = (masked[i] + mask) % PRIME;
                masked[j] = (masked[j] - mask + PRIME) % PRIME;
            }
        }

        let total = masked.reduce(
            (sum, value) => (sum + value) % PRIME,
            0n
        );

        if (total > PRIME / 2n) {
            total -= PRIME;
        }

        return Number(total) / 1000;
    }
}

class DifferentialPrivacy {
    static laplaceNoise(sensitivity, epsilon) {
        if (sensitivity <= 0 || epsilon <= 0) {
            throw new RangeError("Invalid noise parameters");
        }

        // Uniform sample strictly inside (0, 1).
        const integer = crypto.randomBytes(6).readUIntBE(0, 6);
        const u = (integer + 0.5) / (2 ** 48) - 0.5;

        return (
            -sensitivity / epsilon *
            Math.sign(u) *
            Math.log1p(-2 * Math.abs(u))
        );
    }

    static release(sum, sensitivity, epsilon) {
        return sum + this.laplaceNoise(sensitivity, epsilon);
    }
}

class PrivacyProtocol extends EventEmitter {
    #participants = new Map();
    #policy;
    #budget;
    #state = State.CREATED;
    #aggregate = null;
    #release = null;
    #queue = Promise.resolve();

    constructor(policy, sessionId) {
        super();

        if (!(policy instanceof Policy)) {
            throw new TypeError("A valid Policy is required");
        }

        if (typeof sessionId !== "string" || !sessionId.trim()) {
            throw new TypeError("Session ID is required");
        }

        this.#policy = policy;
        this.sessionId = sessionId;
        this.#budget = new PrivacyBudget(policy.maximumBudget);
    }

    get state() {
        return this.#state;
    }

    get budgetRemaining() {
        return this.#budget.remaining;
    }

    get releaseRecord() {
        return this.#release ? { ...this.#release } : null;
    }

    #transition(expected, next) {
        if (this.#state !== expected) {
            throw new StateError(
                `Expected ${expected}, found ${this.#state}`
            );
        }

        this.#state = next;
        this.emit("stateChanged", next);
    }

    register(pseudonym, consented) {
        if (![State.CREATED, State.COLLECTING].includes(this.#state)) {
            throw new StateError("Registration is closed");
        }

        if (!consented) {
            throw new ConsentError("Consent is required");
        }

        if (typeof pseudonym !== "string" || !pseudonym ||
            this.#participants.has(pseudonym)) {
            throw new ProtocolError("Invalid or duplicate pseudonym");
        }

        this.#participants.set(pseudonym, {
            consented: true,
            contribution: null
        });

        this.#state = State.COLLECTING;
        this.emit("participantRegistered", pseudonym);
    }

    /*
     * Contributions are serialized to prevent concurrent duplicate writes.
     * Each participant may submit exactly once.
     */
    submit(pseudonym, value) {
        const operation = this.#queue.then(() => {
            if (this.#state !== State.COLLECTING) {
                throw new StateError("Protocol is not collecting");
            }

            assertFinite(value, "contribution");

            const participant = this.#participants.get(pseudonym);

            if (!participant || !participant.consented) {
                throw new ConsentError("Participant is not authorized");
            }

            if (participant.contribution !== null) {
                throw new ProtocolError("Duplicate contribution");
            }

            const bound = this.#policy.clippingBound;

            participant.contribution = Math.max(
                -bound,
                Math.min(bound, value)
            );

            this.emit("contributionAccepted", pseudonym);
            return participant.contribution;
        });

        this.#queue = operation.catch(() => {});
        return operation;
    }

    async aggregate() {
        await this.#queue;

        if (this.#state !== State.COLLECTING) {
            throw new StateError("Invalid aggregation state");
        }

        const values = [...this.#participants.values()]
            .map(p => p.contribution)
            .filter(value => value !== null);

        if (values.length < this.#policy.minimumParticipants) {
            this.abort();
            throw new CohortError("Minimum cohort not reached");
        }

        this.#aggregate = SecureAggregator.aggregate(values);
        this.#transition(State.COLLECTING, State.AGGREGATED);

        this.emit("aggregationCompleted", {
            participantCount: values.length
        });

        return this.#aggregate;
    }

    async release() {
        await this.#queue;

        if (this.#state !== State.AGGREGATED) {
            throw new StateError("Aggregation must precede release");
        }

        const epsilon = this.#policy.epsilon;
        this.#budget.reserve(epsilon);

        try {
            const sensitivity = 2 * this.#policy.clippingBound;

            const noisySum = DifferentialPrivacy.release(
                this.#aggregate,
                sensitivity,
                epsilon
            );

            const record = Object.freeze({
                releaseId: crypto.randomUUID(),
                sessionId: this.sessionId,
                noisySum,
                epsilon,
                delta: this.#policy.delta,
                cohortSize: [...this.#participants.values()]
                    .filter(p => p.contribution !== null).length,
                budgetRemaining: this.#budget.remaining,
                releasedAt: new Date().toISOString()
            });

            this.#budget.record(record);
            this.#release = record;
            this.#transition(State.AGGREGATED, State.RELEASED);

            this.emit("releaseCompleted", record);
            return { ...record };
        } catch (error) {
            this.#budget.rollback(epsilon);
            this.abort();
            throw error;
        }
    }

    abort() {
        if (this.#state === State.RELEASED) {
            throw new StateError("Released protocol cannot be aborted");
        }

        this.#aggregate = null;

        for (const participant of this.#participants.values()) {
            participant.contribution = null;
        }

        this.#state = State.ABORTED;
        this.emit("protocolAborted");
    }
}

async function demonstrate() {
    const policy = new Policy({
        minimumParticipants: 3,
        clippingBound: 10,
        epsilon: 0.5,
        maximumBudget: 1.5
    });

    const pseudonyms = new PseudonymService();
    const protocol = new PrivacyProtocol(policy, "research-session-01");

    protocol.on("stateChanged", state => {
        process.stdout.write(`State: ${state}\n`);
    });

    protocol.on("releaseCompleted", record => {
        process.stdout.write(
            `Release completed: ${record.releaseId}\n`
        );
    });

    const contributions = [
        ["participant-01", 4.5],
        ["participant-02", 8.2],
        ["participant-03", 12],
        ["participant-04", -3]
    ];

    for (const [identity] of contributions) {
        protocol.register(pseudonyms.identify(identity), true);
    }

    await Promise.all(
        contributions.map(([identity, value]) =>
            protocol.submit(pseudonyms.identify(identity), value)
        )
    );

    const aggregate = await protocol.aggregate();
    console.log("Aggregate before noise:", aggregate);

    const release = await protocol.release();

    console.log("Privacy-preserving release:", release);
    console.log("Remaining budget:", protocol.budgetRemaining);

    // A separate invalid session demonstrates cohort enforcement.
    const invalid = new PrivacyProtocol(
        policy,
        "insufficient-cohort"
    );

    invalid.register("member-1", true);
    await invalid.submit("member-1", 2);

    try {
        await invalid.aggregate();
    } catch (error) {
        console.log("Expected failure:", error.message);
    }
}

demonstrate().catch(error => {
    console.error("Protocol execution failed:", error.message);
    process.exitCode = 1;
});
