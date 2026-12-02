"use strict";

/*
 * Secure Website Connection: HTTPS and TLS.
 *
 * Node.js implementation featuring:
 * - Event-driven connection lifecycle
 * - DNS resolution
 * - TCP connection establishment
 * - TLS negotiation
 * - Certificate and hostname verification
 * - Security policy evaluation
 * - HTTP request execution
 * - Connection failure handling
 *
 * Uses only Node.js built-in modules.
 */

const dns = require("node:dns").promises;
const tls = require("node:tls");
const https = require("node:https");
const crypto = require("node:crypto");
const { EventEmitter } = require("node:events");

const ConnectionState = Object.freeze({
    NEW: "NEW",
    DNS_RESOLVED: "DNS_RESOLVED",
    TCP_CONNECTED: "TCP_CONNECTED",
    TLS_NEGOTIATING: "TLS_NEGOTIATING",
    VERIFIED: "VERIFIED",
    SECURE: "SECURE",
    FAILED: "FAILED"
});

class ConnectionError extends Error {
    constructor(message, code = "CONNECTION_ERROR") {
        super(message);
        this.name = "ConnectionError";
        this.code = code;
    }
}

class SecurityPolicy {
    constructor({
        minimumTLS = "TLSv1.2",
        allowedTLS = ["TLSv1.2", "TLSv1.3"],
        maximumResponseBytes = 1024 * 1024,
        timeoutMs = 8000
    } = {}) {
        this.minimumTLS = minimumTLS;
        this.allowedTLS = new Set(allowedTLS);
        this.maximumResponseBytes = maximumResponseBytes;
        this.timeoutMs = timeoutMs;

        if (!this.allowedTLS.has(minimumTLS)) {
            throw new TypeError("Minimum TLS version is not allowed.");
        }

        if (!Number.isInteger(maximumResponseBytes) ||
            maximumResponseBytes <= 0) {
            throw new TypeError("Invalid response-size limit.");
        }

        if (!Number.isInteger(timeoutMs) ||
            timeoutMs <= 0 || timeoutMs > 60000) {
            throw new TypeError("Invalid timeout.");
        }

        Object.freeze(this);
    }

    validateTLS(version) {
        if (!this.allowedTLS.has(version)) {
            throw new ConnectionError(
                `Negotiated TLS version ${version} is not permitted.`,
                "TLS_POLICY_VIOLATION"
            );
        }

        const versionNumber = {
            "TLSv1.2": 12,
            "TLSv1.3": 13
        };

        if (versionNumber[version] < versionNumber[this.minimumTLS]) {
            throw new ConnectionError(
                "Negotiated TLS version is below the minimum.",
                "TLS_VERSION_TOO_OLD"
            );
        }
    }
}

class SecureConnection extends EventEmitter {
    constructor(hostname, policy = new SecurityPolicy()) {
        super();

        if (typeof hostname !== "string" ||
            hostname.length > 253 ||
            !hostname ||
            /[^a-zA-Z0-9.-]/.test(hostname)) {
            throw new TypeError("Invalid DNS hostname.");
        }

        this.hostname = hostname.toLowerCase();
        this.policy = policy;
        this.state = ConnectionState.NEW;
        this.events = [];
        this.metadata = {};
    }

    transition(next, message) {
        const terminal = [
            ConnectionState.SECURE,
            ConnectionState.FAILED
        ];

        if (terminal.includes(this.state)) {
            throw new ConnectionError(
                "Connection is already in a terminal state."
            );
        }

        this.state = next;

        const event = Object.freeze({
            state: next,
            message,
            timestamp: new Date().toISOString()
        });

        this.events.push(event);
        this.emit("state", event);
    }

    fail(error) {
        if (this.state === ConnectionState.SECURE ||
            this.state === ConnectionState.FAILED) {
            return;
        }

        this.state = ConnectionState.FAILED;

        const event = Object.freeze({
            state: ConnectionState.FAILED,
            message: error.message,
            timestamp: new Date().toISOString()
        });

        this.events.push(event);
        this.emit("failure", event);
    }

    async resolveDNS() {
        try {
            const records = await dns.lookup(this.hostname, {
                all: true,
                verbatim: true
            });

            if (records.length === 0) {
                throw new ConnectionError("DNS returned no addresses.");
            }

            this.metadata.addresses = records;
            this.transition(
                ConnectionState.DNS_RESOLVED,
                `Resolved ${records.length} address record(s).`
            );

            return records;
        } catch (error) {
            throw new ConnectionError(
                `DNS resolution failed: ${error.message}`,
                "DNS_FAILURE"
            );
        }
    }

    async connect() {
        try {
            await this.resolveDNS();

            this.transition(
                ConnectionState.TCP_CONNECTED,
                "TCP connection stage completed by TLS socket."
            );

            this.transition(
                ConnectionState.TLS_NEGOTIATING,
                "Client initiates TLS negotiation."
            );

            const socket = await new Promise((resolve, reject) => {
                const secureSocket = tls.connect({
                    host: this.hostname,
                    port: 443,
                    servername: this.hostname,
                    rejectUnauthorized: true,
                    minVersion: this.policy.minimumTLS,
                    timeout: this.policy.timeoutMs
                });

                secureSocket.once("secureConnect", () => {
                    resolve(secureSocket);
                });

                secureSocket.once("error", reject);

                secureSocket.once("timeout", () => {
                    secureSocket.destroy(
                        new ConnectionError("TLS connection timed out.")
                    );
                    reject(new ConnectionError("TLS timeout."));
                });
            });

            const version = socket.getProtocol();

            this.policy.validateTLS(version);

            if (!socket.authorized) {
                socket.destroy();
                throw new ConnectionError(
                    socket.authorizationError || "Certificate verification failed.",
                    "CERTIFICATE_REJECTED"
                );
            }

            const peer = socket.getPeerCertificate(true);

            if (!peer || !peer.raw) {
                socket.destroy();
                throw new ConnectionError("Peer certificate unavailable.");
            }

            const fingerprint = crypto
                .createHash("sha256")
                .update(peer.raw)
                .digest("hex");

            this.metadata = {
                ...this.metadata,
                tlsVersion: version,
                cipher: socket.getCipher(),
                authorized: socket.authorized,
                fingerprint,
                subject: peer.subject,
                issuer: peer.issuer,
                validFrom: peer.valid_from,
                validTo: peer.valid_to
            };

            this.transition(
                ConnectionState.VERIFIED,
                "Certificate chain and hostname verification passed."
            );

            this.transition(
                ConnectionState.SECURE,
                "TLS session established."
            );

            socket.end();
            return this.metadata;

        } catch (error) {
            this.fail(error);

            if (error instanceof ConnectionError) {
                throw error;
            }

            throw new ConnectionError(
                `Secure connection failed: ${error.message}`,
                "TLS_FAILURE"
            );
        }
    }

    async request(path = "/") {
        if (this.state !== ConnectionState.SECURE) {
            throw new ConnectionError(
                "An HTTPS request requires a verified TLS connection."
            );
        }

        if (!path.startsWith("/") ||
            path.startsWith("//") ||
            /[\r\n]/.test(path)) {
            throw new TypeError("Invalid HTTP request path.");
        }

        return new Promise((resolve, reject) => {
            let received = 0;
            const chunks = [];

            const request = https.request({
                hostname: this.hostname,
                port: 443,
                path,
                method: "GET",
                minVersion: this.policy.minimumTLS,
                rejectUnauthorized: true,
                headers: {
                    "User-Agent": "SecureConnectionInspector/1.0",
                    "Accept": "text/html,application/json"
                },
                timeout: this.policy.timeoutMs
            }, response => {
                response.on("data", chunk => {
                    received += chunk.length;

                    if (received > this.policy.maximumResponseBytes) {
                        request.destroy(
                            new ConnectionError("Response size limit exceeded.")
                        );
                        return;
                    }

                    chunks.push(chunk);
                });

                response.on("end", () => {
                    resolve({
                        statusCode: response.statusCode,
                        headers: response.headers,
                        body: Buffer.concat(chunks).toString("utf8")
                    });
                });

                response.on("error", reject);
            });

            request.on("timeout", () => {
                request.destroy(new ConnectionError("HTTP request timed out."));
            });

            request.on("error", reject);
            request.end();
        });
    }
}

function demonstratePolicyFailures() {
    console.log("\n=== TLS POLICY VALIDATION ===");

    const policy = new SecurityPolicy();

    for (const version of ["TLSv1.2", "TLSv1.3", "TLSv1.1"]) {
        try {
            policy.validateTLS(version);
            console.log(`${version}: ACCEPTED`);
        } catch (error) {
            console.log(`${version}: REJECTED - ${error.message}`);
        }
    }
}

async function main() {
    const hostname = process.argv[2] || "example.com";

    demonstratePolicyFailures();

    const policy = new SecurityPolicy({
        minimumTLS: "TLSv1.2",
        maximumResponseBytes: 1024 * 1024,
        timeoutMs: 8000
    });

    const connection = new SecureConnection(hostname, policy);

    connection.on("state", event => {
        console.log(`[${event.state}] ${event.message}`);
    });

    connection.on("failure", event => {
        console.error(`[SECURITY FAILURE] ${event.message}`);
    });

    try {
        const metadata = await connection.connect();

        console.log("\n=== VERIFIED TLS SESSION ===");
        console.log(JSON.stringify(metadata, null, 2));

        const response = await connection.request("/");

        console.log("\n=== HTTPS RESPONSE ===");
        console.log("Status:", response.statusCode);
        console.log("Content-Type:", response.headers["content-type"]);
        console.log("Body length:", Buffer.byteLength(response.body));

    } catch (error) {
        console.error(error.code || error.name, error.message);
        process.exitCode = 1;
    }
}

if (require.main === module) {
    main();
}

module.exports = {
    ConnectionState,
    ConnectionError,
    SecurityPolicy,
    SecureConnection
};
