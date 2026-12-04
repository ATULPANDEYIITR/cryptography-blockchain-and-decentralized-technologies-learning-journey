"use strict";

/*
 * Authentication and Secure Communication Protocols
 *
 * Node.js implementation emphasizing:
 * - Asynchronous password hashing with scrypt
 * - MFA using TOTP
 * - HMAC message authentication
 * - Challenge-response authentication
 * - Session management
 * - Event-driven security auditing
 * - Rate limiting
 * - Role-based authorization
 * - TLS connection policy
 * - Replay detection
 *
 * Runtime: Node.js 18+
 * Dependencies: Node.js standard library
 */

const crypto = require("node:crypto");
const { EventEmitter } = require("node:events");
const { promisify } = require("node:util");

const scryptAsync = promisify(crypto.scrypt);

class SecurityError extends Error {}
class AuthenticationError extends SecurityError {}
class AuthorizationError extends SecurityError {}

const AccountState = Object.freeze({
    ACTIVE: "ACTIVE",
    LOCKED: "LOCKED",
    DISABLED: "DISABLED"
});

const SessionState = Object.freeze({
    ACTIVE: "ACTIVE",
    REVOKED: "REVOKED",
    EXPIRED: "EXPIRED"
});

const ROLE_PERMISSIONS = Object.freeze({
    USER: new Set([
        "profile:read",
        "profile:update"
    ]),
    ADMIN: new Set([
        "profile:read",
        "profile:update",
        "user:read",
        "user:disable",
        "audit:read"
    ]),
    SERVICE: new Set([
        "api:read",
        "api:write"
    ])
});

function constantTimeEqual(first, second) {
    const a = Buffer.from(first);
    const b = Buffer.from(second);

    if (a.length !== b.length) {
        return false;
    }

    return crypto.timingSafeEqual(a, b);
}

function validateUsername(username) {
    if (
        typeof username !== "string" ||
        !/^[a-zA-Z0-9_]{3,64}$/.test(username)
    ) {
        throw new TypeError("Invalid username.");
    }

    return username.toLowerCase();
}

function validatePassword(password) {
    if (
        typeof password !== "string" ||
        password.length < 12 ||
        password.length > 1024 ||
        !/[a-z]/.test(password) ||
        !/[A-Z]/.test(password) ||
        !/[0-9]/.test(password) ||
        !/[^a-zA-Z0-9]/.test(password)
    ) {
        throw new TypeError("Password does not satisfy security policy.");
    }
}

class PasswordHasher {
    static async hash(password) {
        validatePassword(password);

        const salt = crypto.randomBytes(16);

        const derived = await scryptAsync(
            password,
            salt,
            32,
            {
                N: 16384,
                r: 8,
                p: 1,
                maxmem: 64 * 1024 * 1024
            }
        );

        return {
            salt: salt.toString("base64"),
            hash: Buffer.from(derived).toString("base64"),
            algorithm: "scrypt",
            version: 1
        };
    }

    static async verify(password, stored) {
        if (
            typeof password !== "string" ||
            password.length > 1024 ||
            stored.algorithm !== "scrypt"
        ) {
            return false;
        }

        const salt = Buffer.from(stored.salt, "base64");
        const expected = Buffer.from(stored.hash, "base64");

        if (salt.length !== 16 || expected.length !== 32) {
            return false;
        }

        const candidate = await scryptAsync(
            password,
            salt,
            32,
            {
                N: 16384,
                r: 8,
                p: 1,
                maxmem: 64 * 1024 * 1024
            }
        );

        return constantTimeEqual(candidate, expected);
    }
}

class TotpService {
    static generateSecret() {
        return crypto.randomBytes(20);
    }

    static generate(secret, timestamp = Date.now()) {
        const counter = Math.floor(timestamp / 30000);

        const message = Buffer.alloc(8);

        message.writeBigUInt64BE(BigInt(counter));

        const digest = crypto
            .createHmac("sha1", secret)
            .update(message)
            .digest();

        const offset = digest[digest.length - 1] & 0x0f;

        const binary = digest.readUInt32BE(offset) & 0x7fffffff;

        return String(binary % 1000000).padStart(6, "0");
    }

    static verify(secret, code, timestamp = Date.now(), window = 1) {
        if (!/^\d{6}$/.test(code)) {
            return false;
        }

        const counter = Math.floor(timestamp / 30000);

        for (let offset = -window; offset <= window; offset++) {
            const expected = this.generate(
                secret,
                (counter + offset) * 30000
            );

            if (constantTimeEqual(expected, code)) {
                return true;
            }
        }

        return false;
    }
}

class SlidingWindowLimiter {
    constructor(maximum = 5, durationMs = 60000) {
        if (maximum < 1 || durationMs < 1) {
            throw new RangeError("Invalid limiter configuration.");
        }

        this.maximum = maximum;
        this.durationMs = durationMs;
        this.events = new Map();
    }

    allow(identity, now = Date.now()) {
        let attempts = this.events.get(identity) || [];

        attempts = attempts.filter(
            timestamp => now - timestamp < this.durationMs
        );

        if (attempts.length >= this.maximum) {
            this.events.set(identity, attempts);
            return false;
        }

        attempts.push(now);
        this.events.set(identity, attempts);

        return true;
    }
}

class SessionStore {
    constructor(lifetimeMs = 30 * 60 * 1000) {
        this.lifetimeMs = lifetimeMs;
        this.sessions = new Map();
    }

    create(userId) {
        const sessionId = crypto.randomBytes(32).toString("base64url");

        const session = {
            sessionId,
            userId,
            createdAt: Date.now(),
            expiresAt: Date.now() + this.lifetimeMs,
            state: SessionState.ACTIVE
        };

        this.sessions.set(sessionId, session);

        return session;
    }

    get(sessionId) {
        const session = this.sessions.get(sessionId);

        if (!session || session.state !== SessionState.ACTIVE) {
            throw new AuthenticationError("Invalid session.");
        }

        if (Date.now() >= session.expiresAt) {
            session.state = SessionState.EXPIRED;
            throw new AuthenticationError("Session expired.");
        }

        return session;
    }

    revoke(sessionId) {
        const session = this.get(sessionId);
        session.state = SessionState.REVOKED;
    }
}

class AuthorizationService {
    static check(role, permission) {
        const permissions = ROLE_PERMISSIONS[role];

        if (!permissions || !permissions.has(permission)) {
            throw new AuthorizationError("Access denied.");
        }

        return true;
    }
}

class SecureMessageChannel {
    constructor(secret) {
        if (!Buffer.isBuffer(secret) || secret.length < 32) {
            throw new TypeError("A 32-byte channel secret is required.");
        }

        this.secret = secret;
        this.receivedNonces = new Set();
    }

    canonicalize(message, nonce) {
        if (
            typeof nonce !== "string" ||
            nonce.length < 16 ||
            nonce.length > 128
        ) {
            throw new TypeError("Invalid nonce.");
        }

        return JSON.stringify({
            nonce,
            message
        });
    }

    sign(message, nonce) {
        return crypto
            .createHmac("sha256", this.secret)
            .update(this.canonicalize(message, nonce))
            .digest("hex");
    }

    verify(message, nonce, signature) {
        if (this.receivedNonces.has(nonce)) {
            throw new SecurityError("Replay detected.");
        }

        if (!/^[a-f0-9]{64}$/.test(signature)) {
            throw new SecurityError("Invalid signature format.");
        }

        const expected = this.sign(message, nonce);

        if (!constantTimeEqual(expected, signature)) {
            throw new SecurityError("Invalid message signature.");
        }

        this.receivedNonces.add(nonce);

        return true;
    }
}

class ChallengeResponse {
    constructor() {
        this.challenges = new Map();
    }

    issue(identity) {
        const challenge = crypto.randomBytes(32).toString("hex");

        this.challenges.set(identity, {
            challenge,
            expiresAt: Date.now() + 30000
        });

        return challenge;
    }

    verify(identity, response, sharedSecret) {
        const record = this.challenges.get(identity);

        if (!record || Date.now() >= record.expiresAt) {
            throw new AuthenticationError("Challenge expired.");
        }

        const expected = crypto
            .createHmac("sha256", sharedSecret)
            .update(record.challenge)
            .digest("hex");

        this.challenges.delete(identity);

        if (!constantTimeEqual(expected, response)) {
            throw new AuthenticationError("Challenge verification failed.");
        }

        return true;
    }
}

class SecurityAudit extends EventEmitter {
    constructor() {
        super();

        this.records = [];

        this.on("security-event", event => {
            const record = Object.freeze({
                timestamp: new Date().toISOString(),
                event: event.event,
                identity: event.identity,
                outcome: event.outcome
            });

            this.records.push(record);

            process.stdout.write(
                JSON.stringify(record) + "\n"
            );
        });
    }

    record(event, identity, outcome) {
        this.emit("security-event", {
            event,
            identity,
            outcome
        });
    }
}

class AuthenticationService {
    constructor() {
        this.users = new Map();
        this.sessions = new SessionStore();
        this.limiter = new SlidingWindowLimiter();
        this.audit = new SecurityAudit();
    }

    async register(username, password, role = "USER") {
        username = validateUsername(username);
        validatePassword(password);

        if (!ROLE_PERMISSIONS[role]) {
            throw new TypeError("Unknown role.");
        }

        if (this.users.has(username)) {
            throw new SecurityError("Account already exists.");
        }

        const credentials = await PasswordHasher.hash(password);

        const user = {
            id: crypto.randomUUID(),
            username,
            credentials,
            totpSecret: TotpService.generateSecret(),
            role,
            state: AccountState.ACTIVE,
            failedAttempts: 0
        };

        this.users.set(username, user);

        this.audit.record("registration", user.id, "success");

        return user;
    }

    async login(username, password, code, source) {
        username = validateUsername(username);

        if (!this.limiter.allow(source)) {
            this.audit.record("login", username, "rate_limited");
            throw new AuthenticationError("Rate limit exceeded.");
        }

        const user = this.users.get(username);

        if (!user || user.state !== AccountState.ACTIVE) {
            throw new AuthenticationError("Invalid credentials.");
        }

        const validPassword = await PasswordHasher.verify(
            password,
            user.credentials
        );

        if (!validPassword) {
            user.failedAttempts++;

            if (user.failedAttempts >= 5) {
                user.state = AccountState.LOCKED;
            }

            this.audit.record("login", user.id, "failure");

            throw new AuthenticationError("Invalid credentials.");
        }

        if (!TotpService.verify(user.totpSecret, code)) {
            this.audit.record("login", user.id, "mfa_failure");
            throw new AuthenticationError("Invalid credentials.");
        }

        user.failedAttempts = 0;

        const session = this.sessions.create(user.id);

        this.audit.record("login", user.id, "success");

        return {
            userId: user.id,
            sessionId: session.sessionId,
            role: user.role
        };
    }

    authorize(sessionId, permission) {
        const session = this.sessions.get(sessionId);

        const user = [...this.users.values()].find(
            item => item.id === session.userId
        );

        if (!user || user.state !== AccountState.ACTIVE) {
            throw new AuthenticationError("Account unavailable.");
        }

        AuthorizationService.check(user.role, permission);

        this.audit.record(
            "authorization",
            user.id,
            permission
        );

        return true;
    }

    logout(sessionId) {
        const session = this.sessions.get(sessionId);

        this.sessions.revoke(sessionId);

        this.audit.record(
            "logout",
            session.userId,
            "success"
        );
    }
}

function validateTlsPeer(peer) {
    if (!peer || typeof peer !== "object") {
        throw new SecurityError("Missing TLS peer information.");
    }

    if (!["TLSv1.2", "TLSv1.3"].includes(peer.protocol)) {
        throw new SecurityError("Unsupported TLS protocol.");
    }

    if (peer.authorized !== true) {
        throw new SecurityError("Peer certificate is not authorized.");
    }

    if (peer.hostnameVerified !== true) {
        throw new SecurityError("Hostname verification failed.");
    }

    return true;
}

async function main() {
    console.log("\nSECURE AUTHENTICATION DEMONSTRATION");

    const service = new AuthenticationService();

    const user = await service.register(
        "secure_user",
        "StrongPassword#2026"
    );

    const code = TotpService.generate(user.totpSecret);

    const result = await service.login(
        "secure_user",
        "StrongPassword#2026",
        code,
        "192.0.2.10"
    );

    console.log("Authenticated:", result.userId);

    service.authorize(
        result.sessionId,
        "profile:read"
    );

    try {
        service.authorize(
            result.sessionId,
            "user:disable"
        );
    } catch (error) {
        console.log("Expected access denial:", error.message);
    }

    const secret = crypto.randomBytes(32);

    const channel = new SecureMessageChannel(secret);

    const message = {
        transactionId: "TX-1001",
        operation: "account_status"
    };

    const nonce = crypto.randomBytes(16).toString("hex");

    const signature = channel.sign(message, nonce);

    console.log(
        "Message verified:",
        channel.verify(message, nonce, signature)
    );

    try {
        channel.verify(message, nonce, signature);
    } catch (error) {
        console.log("Expected replay rejection:", error.message);
    }

    const challengeService = new ChallengeResponse();

    const challenge = challengeService.issue("service-A");

    const serviceSecret = crypto.randomBytes(32);

    const response = crypto
        .createHmac("sha256", serviceSecret)
        .update(challenge)
        .digest("hex");

    console.log(
        "Challenge verified:",
        challengeService.verify(
            "service-A",
            response,
            serviceSecret
        )
    );

    validateTlsPeer({
        protocol: "TLSv1.3",
        authorized: true,
        hostnameVerified: true
    });

    console.log("TLS peer validation successful.");

    service.logout(result.sessionId);

    try {
        service.sessions.get(result.sessionId);
    } catch (error) {
        console.log("Expected session rejection:", error.message);
    }

    console.log("Audit records:", service.audit.records.length);
}

main().catch(error => {
    console.error("Execution failed:", error.message);
    process.exitCode = 1;
});
