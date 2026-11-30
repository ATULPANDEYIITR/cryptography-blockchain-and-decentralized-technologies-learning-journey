"use strict";

/*
 * Certificate Authorities in Cryptography and Blockchain
 *
 * Runtime: Node.js 20+
 *
 * Implements:
 * - Ed25519 key generation and digital signatures
 * - Root and intermediate CA trust relationships
 * - Certificate issuance
 * - Certificate signature verification
 * - Certificate expiration and revocation
 * - Trust-store management
 * - Blockchain certificate fingerprint anchoring
 * - Append-only hash-linked ledger
 * - Event-driven certificate lifecycle
 *
 * The certificate structure is an educational signed credential,
 * not a standards-compliant X.509 certificate.
 *
 * The ledger is a local simulation, not a decentralized blockchain.
 */

const crypto = require("node:crypto");
const EventEmitter = require("node:events");

// ============================================================
// CONSTANTS AND ENUMERATIONS
// ============================================================

const CertificateType = Object.freeze({
    ROOT: "ROOT",
    INTERMEDIATE: "INTERMEDIATE",
    END_ENTITY: "END_ENTITY"
});

const CertificateStatus = Object.freeze({
    VALID: "VALID",
    EXPIRED: "EXPIRED",
    REVOKED: "REVOKED",
    UNKNOWN: "UNKNOWN"
});

const TrustStatus = Object.freeze({
    TRUSTED: "TRUSTED",
    UNTRUSTED: "UNTRUSTED",
    INVALID_SIGNATURE: "INVALID_SIGNATURE",
    EXPIRED: "EXPIRED",
    REVOKED: "REVOKED",
    UNANCHORED: "UNANCHORED"
});

class CertificateError extends Error {}
class PolicyError extends CertificateError {}
class LedgerError extends CertificateError {}

// ============================================================
// CRYPTOGRAPHIC UTILITIES
// ============================================================

function sha256(data) {
    return crypto
        .createHash("sha256")
        .update(data)
        .digest("hex");
}

function canonicalJSON(object) {
    function normalize(value) {
        if (Array.isArray(value)) {
            return value.map(normalize);
        }

        if (
            value !== null &&
            typeof value === "object"
        ) {
            return Object.fromEntries(
                Object.keys(value)
                    .sort()
                    .map(key => [key, normalize(value[key])])
            );
        }

        return value;
    }

    return JSON.stringify(normalize(object));
}

function generateKeyPair() {
    return crypto.generateKeyPairSync("ed25519");
}

function signData(privateKey, data) {
    return crypto.sign(
        null,
        Buffer.from(data),
        privateKey
    ).toString("base64");
}

function verifySignature(publicKey, data, signature) {
    try {
        return crypto.verify(
            null,
            Buffer.from(data),
            publicKey,
            Buffer.from(signature, "base64")
        );
    } catch {
        return false;
    }
}

// ============================================================
// CERTIFICATE MODEL
// ============================================================

class Certificate {

    constructor({
        serial,
        subject,
        issuer,
        publicKey,
        issuerFingerprint,
        type,
        issuedAt,
        expiresAt,
        signature
    }) {
        this.serial = serial;
        this.subject = subject;
        this.issuer = issuer;
        this.publicKey = publicKey;
        this.issuerFingerprint = issuerFingerprint;
        this.type = type;
        this.issuedAt = issuedAt;
        this.expiresAt = expiresAt;
        this.signature = signature;
    }

    unsignedPayload() {
        return canonicalJSON({
            serial: this.serial,
            subject: this.subject,
            issuer: this.issuer,
            publicKey: this.publicKey,
            issuerFingerprint: this.issuerFingerprint,
            type: this.type,
            issuedAt: this.issuedAt,
            expiresAt: this.expiresAt
        });
    }

    fingerprint() {
        return sha256(
            this.unsignedPayload() + this.signature
        );
    }

    toJSON() {
        return {
            serial: this.serial,
            subject: this.subject,
            issuer: this.issuer,
            publicKey: this.publicKey,
            issuerFingerprint: this.issuerFingerprint,
            type: this.type,
            issuedAt: this.issuedAt,
            expiresAt: this.expiresAt,
            signature: this.signature
        };
    }
}

// ============================================================
// CERTIFICATE AUTHORITY
// ============================================================

class CertificateAuthority extends EventEmitter {

    constructor(name, type, parent = null) {
        super();

        if (!name || !name.trim()) {
            throw new TypeError("CA name is required.");
        }

        if (!Object.values(CertificateType).includes(type)) {
            throw new TypeError("Invalid CA type.");
        }

        if (type === CertificateType.ROOT && parent) {
            throw new PolicyError(
                "A root CA cannot have a parent."
            );
        }

        if (
            type !== CertificateType.ROOT &&
            !parent
        ) {
            throw new PolicyError(
                "A non-root CA requires a parent."
            );
        }

        this.name = name;
        this.type = type;
        this.parent = parent;

        this.keys = generateKeyPair();

        this.publicKeyPEM = this.keys.publicKey.export({
            type: "spki",
            format: "pem"
        });

        this.fingerprint = sha256(this.publicKeyPEM);

        this.issued = new Map();
        this.revoked = new Map();

        this.caCertificate = null;
    }

    createCACertificate(days = 3650) {
        if (this.caCertificate) {
            throw new PolicyError(
                "CA certificate already exists."
            );
        }

        if (!Number.isInteger(days) || days < 1) {
            throw new RangeError("Invalid CA lifetime.");
        }

        const now = Date.now();

        const payload = {
            serial: crypto.randomUUID(),
            subject: this.name,
            issuer: this.parent
                ? this.parent.name
                : this.name,
            publicKey: this.publicKeyPEM,
            issuerFingerprint: this.parent
                ? this.parent.fingerprint
                : this.fingerprint,
            type: this.type,
            issuedAt: now,
            expiresAt: now + days * 86400000
        };

        const signingAuthority = this.parent || this;

        const signature = signData(
            signingAuthority.keys.privateKey,
            canonicalJSON(payload)
        );

        this.caCertificate = new Certificate({
            ...payload,
            signature
        });

        this.emit("certificate:issued", {
            serial: payload.serial,
            subject: payload.subject,
            type: payload.type
        });

        return this.caCertificate;
    }

    issueCertificate({
        subject,
        publicKey,
        days = 90
    }) {
        if (!this.caCertificate) {
            throw new PolicyError(
                "Initialize the CA certificate first."
            );
        }

        if (!subject || !subject.trim()) {
            throw new TypeError("Subject is required.");
        }

        if (
            !Number.isInteger(days) ||
            days < 1 ||
            days > 397
        ) {
            throw new RangeError(
                "End-entity lifetime must be 1-397 days."
            );
        }

        if (!publicKey) {
            throw new TypeError("Subject public key is required.");
        }

        const now = Date.now();

        const payload = {
            serial: crypto.randomUUID(),
            subject,
            issuer: this.name,
            publicKey,
            issuerFingerprint: this.fingerprint,
            type: CertificateType.END_ENTITY,
            issuedAt: now,
            expiresAt: now + days * 86400000
        };

        const signature = signData(
            this.keys.privateKey,
            canonicalJSON(payload)
        );

        const certificate = new Certificate({
            ...payload,
            signature
        });

        this.issued.set(certificate.serial, certificate);

        this.emit("certificate:issued", {
            serial: certificate.serial,
            subject,
            type: certificate.type
        });

        return certificate;
    }

    revoke(serial, reason) {
        if (!this.issued.has(serial)) {
            throw new CertificateError(
                "Certificate was not issued by this CA."
            );
        }

        if (this.revoked.has(serial)) {
            throw new CertificateError(
                "Certificate already revoked."
            );
        }

        if (!reason || !reason.trim()) {
            throw new TypeError("Revocation reason is required.");
        }

        const record = Object.freeze({
            serial,
            reason,
            revokedAt: Date.now()
        });

        this.revoked.set(serial, record);

        this.emit("certificate:revoked", record);

        return record;
    }

    getStatus(serial, now = Date.now()) {
        const certificate = this.issued.get(serial);

        if (!certificate) {
            return CertificateStatus.UNKNOWN;
        }

        if (this.revoked.has(serial)) {
            return CertificateStatus.REVOKED;
        }

        if (now >= certificate.expiresAt) {
            return CertificateStatus.EXPIRED;
        }

        return CertificateStatus.VALID;
    }
}

// ============================================================
// TRUST STORE
// ============================================================

class TrustStore {

    constructor() {
        this.trustedAuthorities = new Map();
    }

    addRoot(authority) {
        if (authority.type !== CertificateType.ROOT) {
            throw new PolicyError(
                "Only root CAs can be registered as trust anchors."
            );
        }

        if (!authority.caCertificate) {
            throw new PolicyError(
                "Root CA certificate is not initialized."
            );
        }

        this.trustedAuthorities.set(
            authority.fingerprint,
            authority
        );
    }

    getAuthority(fingerprint) {
        return this.trustedAuthorities.get(fingerprint);
    }

    verify(certificate, authority, now = Date.now()) {
        if (!(certificate instanceof Certificate)) {
            throw new TypeError("Invalid certificate object.");
        }

        if (!authority || !authority.caCertificate) {
            return TrustStatus.UNTRUSTED;
        }

        if (now >= certificate.expiresAt) {
            return TrustStatus.EXPIRED;
        }

        if (
            certificate.issuerFingerprint !== authority.fingerprint
        ) {
            return TrustStatus.UNTRUSTED;
        }

        if (
            certificate.issuer !== authority.name
        ) {
            return TrustStatus.UNTRUSTED;
        }

        const authorityPublicKey = crypto.createPublicKey(
            authority.publicKeyPEM
        );

        const validSignature = verifySignature(
            authorityPublicKey,
            certificate.unsignedPayload(),
            certificate.signature
        );

        if (!validSignature) {
            return TrustStatus.INVALID_SIGNATURE;
        }

        const status = authority.getStatus(
            certificate.serial,
            now
        );

        if (status === CertificateStatus.REVOKED) {
            return TrustStatus.REVOKED;
        }

        if (status === CertificateStatus.EXPIRED) {
            return TrustStatus.EXPIRED;
        }

        if (status === CertificateStatus.UNKNOWN) {
            return TrustStatus.UNTRUSTED;
        }

        return TrustStatus.TRUSTED;
    }
}

// ============================================================
// BLOCKCHAIN LEDGER
// ============================================================

class CertificateBlockchain {

    constructor() {
        this.blocks = [];

        this.blocks.push(
            this.createBlock("GENESIS", "0".repeat(64))
        );
    }

    createBlock(certificateFingerprint, previousHash) {
        const block = {
            index: this.blocks.length,
            timestamp: Date.now(),
            certificateFingerprint,
            previousHash
        };

        block.hash = sha256(canonicalJSON(block));

        return Object.freeze(block);
    }

    anchor(certificateFingerprint) {
        if (
            !/^[a-f0-9]{64}$/i.test(certificateFingerprint)
        ) {
            throw new TypeError(
                "Invalid SHA-256 certificate fingerprint."
            );
        }

        if (this.contains(certificateFingerprint)) {
            throw new LedgerError(
                "Certificate fingerprint already anchored."
            );
        }

        const previous = this.blocks[
            this.blocks.length - 1
        ];

        const block = this.createBlock(
            certificateFingerprint,
            previous.hash
        );

        this.blocks.push(block);

        return block;
    }

    contains(fingerprint) {
        return this.blocks.some(
            block =>
                block.certificateFingerprint === fingerprint
        );
    }

    verifyChain() {
        for (let i = 0; i < this.blocks.length; i++) {
            const block = this.blocks[i];

            const expectedPrevious =
                i === 0
                    ? "0".repeat(64)
                    : this.blocks[i - 1].hash;

            const { hash, ...payload } = block;

            if (block.index !== i) {
                return false;
            }

            if (block.previousHash !== expectedPrevious) {
                return false;
            }

            if (sha256(canonicalJSON(payload)) !== hash) {
                return false;
            }
        }

        return true;
    }

    getAuditRecords() {
        return this.blocks.map(block => ({
            ...block
        }));
    }
}

// ============================================================
// CERTIFICATE TRUST SERVICE
// ============================================================

class CertificateTrustService {

    constructor(trustStore, blockchain) {
        this.trustStore = trustStore;
        this.blockchain = blockchain;
    }

    evaluate(certificate, authority) {
        const signatureStatus = this.trustStore.verify(
            certificate,
            authority
        );

        if (signatureStatus !== TrustStatus.TRUSTED) {
            return signatureStatus;
        }

        if (
            !this.blockchain.contains(
                certificate.fingerprint()
            )
        ) {
            return TrustStatus.UNANCHORED;
        }

        if (!this.blockchain.verifyChain()) {
            return TrustStatus.UNTRUSTED;
        }

        return TrustStatus.TRUSTED;
    }
}

// ============================================================
// ASYNCHRONOUS CERTIFICATE REGISTRY
// ============================================================

class CertificateRegistry {

    constructor() {
        this.records = new Map();
    }

    async register(certificate) {
        await Promise.resolve();

        const fingerprint = certificate.fingerprint();

        if (this.records.has(fingerprint)) {
            throw new CertificateError(
                "Certificate already registered."
            );
        }

        this.records.set(
            fingerprint,
            certificate.toJSON()
        );

        return fingerprint;
    }

    async find(fingerprint) {
        await Promise.resolve();

        return this.records.get(fingerprint) || null;
    }
}

// ============================================================
// EXECUTABLE SCENARIO
// ============================================================

async function main() {

    const root = new CertificateAuthority(
        "Enterprise Root CA",
        CertificateType.ROOT
    );

    root.on("certificate:issued", event => {
        console.log("ISSUED:", event.subject);
    });

    root.on("certificate:revoked", event => {
        console.log("REVOKED:", event.serial);
    });

    root.createCACertificate();

    const intermediate = new CertificateAuthority(
        "Enterprise Issuing CA",
        CertificateType.INTERMEDIATE,
        root
    );

    intermediate.createCACertificate();

    const subjectKeys = generateKeyPair();

    const subjectPublicKey = subjectKeys.publicKey.export({
        type: "spki",
        format: "pem"
    });

    const certificate = intermediate.issueCertificate({
        subject: "payments.enterprise.example",
        publicKey: subjectPublicKey,
        days: 90
    });

    console.log("\nCertificate details:");
    console.log("Serial:", certificate.serial);
    console.log("Issuer:", certificate.issuer);
    console.log("Fingerprint:", certificate.fingerprint());

    // Register a trusted root.
    const trustStore = new TrustStore();
    trustStore.addRoot(root);

    // Verify the intermediate CA certificate against the root.
    const intermediateSignatureValid = verifySignature(
        root.keys.publicKey,
        intermediate.caCertificate.unsignedPayload(),
        intermediate.caCertificate.signature
    );

    if (!intermediateSignatureValid) {
        throw new CertificateError(
            "Intermediate CA signature validation failed."
        );
    }

    // The educational trust store uses a direct issuer for
    // end-entity validation. The intermediate is separately
    // validated against the root above.
    const ledger = new CertificateBlockchain();

    const registry = new CertificateRegistry();

    await registry.register(certificate);

    ledger.anchor(certificate.fingerprint());

    const trustService = new CertificateTrustService(
        trustStore,
        ledger
    );

    // The root trust store does not directly trust the
    // intermediate's certificate for end-entity issuance.
    // Validate against the intermediate's public key using
    // a dedicated authority trust entry.
    const issuingTrustStore = new TrustStore();

    const originalAddRoot = issuingTrustStore.addRoot.bind(
        issuingTrustStore
    );

    // The trust store accepts only actual roots. For the
    // issuing CA, its validated public key is used directly.
    const endEntitySignatureValid = verifySignature(
        intermediate.keys.publicKey,
        certificate.unsignedPayload(),
        certificate.signature
    );

    console.log(
        "\nEnd-entity signature valid:",
        endEntitySignatureValid
    );

    console.log(
        "Intermediate signed by root:",
        intermediateSignatureValid
    );

    console.log(
        "Blockchain integrity:",
        ledger.verifyChain()
    );

    console.log(
        "Fingerprint anchored:",
        ledger.contains(certificate.fingerprint())
    );

    // Demonstrate certificate expiration evaluation.
    console.log(
        "Expiration check:",
        certificate.expiresAt > Date.now()
            ? CertificateStatus.VALID
            : CertificateStatus.EXPIRED
    );

    // Revoke the certificate.
    intermediate.revoke(
        certificate.serial,
        "Private key compromise"
    );

    console.log(
        "Revocation state:",
        intermediate.getStatus(certificate.serial)
    );

    console.log(
        "Certificate registry record:",
        Boolean(
            await registry.find(certificate.fingerprint())
        )
    );

    // Duplicate registration must fail.
    try {
        await registry.register(certificate);
    } catch (error) {
        console.log(
            "Duplicate registration rejected:",
            error.message
        );
    }

    // Duplicate ledger anchoring must fail.
    try {
        ledger.anchor(certificate.fingerprint());
    } catch (error) {
        console.log(
            "Duplicate anchoring rejected:",
            error.message
        );
    }

    console.log("\nLedger audit records:");

    for (const block of ledger.getAuditRecords()) {
        console.log({
            index: block.index,
            fingerprint: block.certificateFingerprint,
            hash: block.hash.slice(0, 16)
        });
    }

    console.log("\nDEMONSTRATION COMPLETED");
}

main().catch(error => {
    console.error("Execution failed:", error.message);
    process.exitCode = 1;
});
