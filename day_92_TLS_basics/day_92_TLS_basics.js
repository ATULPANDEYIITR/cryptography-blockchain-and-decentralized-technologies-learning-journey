
"use strict";

/*
 * TLS Basics: Event-driven TLS monitoring and policy evaluation.
 * Runtime: Node.js 20+
 *
 * Demonstrates:
 * - TLS client configuration
 * - Certificate validation
 * - Event-driven handshake monitoring
 * - Protocol negotiation
 * - ALPN
 * - Connection timeouts
 * - Secure endpoint inspection
 */

const tls = require("node:tls");
const crypto = require("node:crypto");
const { EventEmitter } = require("node:events");

const TLS_VERSION_ORDER = new Map([
    ["TLSv1.2", 12],
    ["TLSv1.3", 13]
]);

class TLSError extends Error {
    constructor(message, code = "TLS_ERROR") {
        super(message);
        this.name = "TLSError";
        this.code = code;
    }
}

class TLSPolicy {
    constructor({
        minimumVersion = "TLSv1.2",
        maximumVersion = "TLSv1.3",
        requiredALPN = ["h2", "http/1.1"],
        requireCertificate = true,
        requireHostname = true
    } = {}) {
        this.minimumVersion = minimumVersion;
        this.maximumVersion = maximumVersion;
        this.requiredALPN = Object.freeze([...requiredALPN]);
        this.requireCertificate = requireCertificate;
        this.requireHostname = requireHostname;

        this.validate();
        Object.freeze(this);
    }

    validate() {
        const min = TLS_VERSION_ORDER.get(this.minimumVersion);
        const max = TLS_VERSION_ORDER.get(this.maximumVersion);

        if (!min || !max || min > max) {
            throw new TLSError("Invalid TLS version range.");
        }

        if (!this.requireCertificate || !this.requireHostname) {
            throw new TLSError(
                "Certificate and hostname verification are mandatory."
            );
        }

        if (
            !Array.isArray(this.requiredALPN) ||
            this.requiredALPN.length === 0 ||
            this.requiredALPN.some(
                protocol => typeof protocol !== "string" || !protocol
            )
        ) {
            throw new TLSError("Invalid ALPN configuration.");
        }
    }

    accepts(version) {
        const value = TLS_VERSION_ORDER.get(version);

        if (!value) return false;

        return (
            value >= TLS_VERSION_ORDER.get(this.minimumVersion) &&
            value <= TLS_VERSION_ORDER.get(this.maximumVersion)
        );
    }
}

class CertificateInspector {
    static inspect(socket, hostname) {
        const certificate = socket.getPeerCertificate(true);

        if (!certificate || Object.keys(certificate).length === 0) {
            throw new TLSError("Server did not provide a certificate.");
        }

        const authorizationError = socket.authorizationError;

        if (!socket.authorized) {
            throw new TLSError(
                `Certificate authorization failed: ${authorizationError}`,
                "CERTIFICATE_ERROR"
            );
        }

        if (!tls.checkServerIdentity(hostname, certificate)) {
            // The built-in check returns undefined on success.
        } else {
            throw new TLSError("Certificate hostname verification failed.");
        }

        return {
            subject: certificate.subject,
            issuer: certificate.issuer,
            validFrom: certificate.valid_from,
            validTo: certificate.valid_to,
            fingerprint256: certificate.fingerprint256,
            serialNumber: certificate.serialNumber,
            subjectAltName: certificate.subjectaltname
        };
    }
}

class TLSMonitor extends EventEmitter {
    constructor(policy) {
        super();
        this.policy = policy;
        this.activeConnections = new Set();
        this.statistics = {
            successful: 0,
            failed: 0,
            timeouts: 0
        };
    }

    connect({
        host,
        port = 443,
        timeout = 5000
    }) {
        return new Promise((resolve, reject) => {
            if (
                typeof host !== "string" ||
                !host ||
                host.length > 253
            ) {
                reject(new TLSError("Invalid hostname."));
                return;
            }

            if (!Number.isInteger(port) || port < 1 || port > 65535) {
                reject(new TLSError("Invalid TCP port."));
                return;
            }

            if (!Number.isFinite(timeout) || timeout <= 0) {
                reject(new TLSError("Invalid timeout."));
                return;
            }

            const socket = tls.connect({
                host,
                port,
                servername: host,
                minVersion: this.policy.minimumVersion,
                maxVersion: this.policy.maximumVersion,
                rejectUnauthorized: true,
                checkServerIdentity: tls.checkServerIdentity,
                ALPNProtocols: this.policy.requiredALPN,
                timeout
            });

            this.activeConnections.add(socket);

            let settled = false;

            const cleanup = () => {
                this.activeConnections.delete(socket);
            };

            const fail = error => {
                if (settled) return;

                settled = true;
                cleanup();

                this.statistics.failed++;

                if (error.code === "TLS_TIMEOUT") {
                    this.statistics.timeouts++;
                }

                this.emit("connectionFailed", {
                    host,
                    message: error.message
                });

                reject(error);
            };

            socket.setTimeout(timeout, () => {
                const error = new TLSError(
                    "TLS connection timed out.",
                    "TLS_TIMEOUT"
                );

                socket.destroy(error);
                fail(error);
            });

            socket.once("error", error => {
                fail(new TLSError(error.message, error.code));
            });

            socket.once("secureConnect", () => {
                if (settled) return;

                try {
                    const version = socket.getProtocol();

                    if (!this.policy.accepts(version)) {
                        throw new TLSError(
                            `Negotiated protocol ${version} violates policy.`
                        );
                    }

                    const certificate = CertificateInspector.inspect(
                        socket,
                        host
                    );

                    const result = Object.freeze({
                        host,
                        port,
                        protocol: version,
                        cipher: socket.getCipher(),
                        alpn: socket.alpnProtocol || null,
                        authorized: socket.authorized,
                        certificate,
                        inspectedAt: new Date().toISOString()
                    });

                    settled = true;
                    cleanup();

                    this.statistics.successful++;

                    this.emit("secureConnection", result);

                    resolve(result);

                } catch (error) {
                    socket.destroy();
                    fail(error);
                }
            });
        });
    }

    shutdown() {
        for (const socket of this.activeConnections) {
            socket.destroy();
        }

        this.activeConnections.clear();
    }

    getStatistics() {
        return Object.freeze({ ...this.statistics });
    }
}

class TLSHandshakeSimulator {
    constructor() {
        this.state = "INITIAL";
        this.events = [];
    }

    transition(nextState, description) {
        this.state = nextState;

        this.events.push(Object.freeze({
            state: nextState,
            description,
            timestamp: new Date().toISOString()
        }));
    }

    negotiate(clientVersions, serverVersions) {
        this.transition(
            "CLIENT_HELLO",
            "Client sends supported versions, SNI, ALPN and key shares."
        );

        const common = clientVersions.filter(
            version => serverVersions.includes(version)
        );

        common.sort(
            (a, b) => TLS_VERSION_ORDER.get(b) - TLS_VERSION_ORDER.get(a)
        );

        if (common.length === 0) {
            this.transition("FAILED", "No common TLS version.");
            throw new TLSError("Protocol negotiation failed.");
        }

        const selected = common[0];

        this.transition(
            "SERVER_HELLO",
            `Server selects ${selected}.`
        );

        this.transition(
            "CERTIFICATE",
            "Server provides its certificate chain."
        );

        this.transition(
            "KEY_EXCHANGE",
            "Authenticated key exchange derives traffic secrets."
        );

        this.transition(
            "SECURE",
            "Finished messages verify handshake integrity."
        );

        return selected;
    }
}

async function main() {
    const simulator = new TLSHandshakeSimulator();

    const version = simulator.negotiate(
        ["TLSv1.2", "TLSv1.3"],
        ["TLSv1.2", "TLSv1.3"]
    );

    console.log("Simulated protocol:", version);

    for (const event of simulator.events) {
        console.log(event.state, event.description);
    }

    const policy = new TLSPolicy();

    const monitor = new TLSMonitor(policy);

    monitor.on("secureConnection", result => {
        console.log("\nSecure connection established");
        console.log("Host:", result.host);
        console.log("Protocol:", result.protocol);
        console.log("Cipher:", result.cipher.name);
        console.log("ALPN:", result.alpn);
        console.log("Certificate issuer:", result.certificate.issuer);
    });

    monitor.on("connectionFailed", error => {
        console.error("Connection failed:", error);
    });

    const host = process.argv[2];

    if (host) {
        try {
            const result = await monitor.connect({
                host,
                port: 443,
                timeout: 5000
            });

            console.log("Inspection completed:", result.inspectedAt);

        } finally {
            monitor.shutdown();
        }
    } else {
        console.log("\nNo host supplied. Live inspection skipped.");
    }

    console.log("\nStatistics:", monitor.getStatistics());

    // Deterministic policy validation tests.
    if (!policy.accepts("TLSv1.2")) {
        throw new Error("TLS 1.2 should be accepted.");
    }

    if (!policy.accepts("TLSv1.3")) {
        throw new Error("TLS 1.3 should be accepted.");
    }

    if (policy.accepts("TLSv1.1")) {
        throw new Error("TLS 1.1 must be rejected.");
    }

    console.log("Policy assertions passed.");
}

main().catch(error => {
    console.error("Fatal TLS error:", error.message);
    process.exitCode = 1;
});
