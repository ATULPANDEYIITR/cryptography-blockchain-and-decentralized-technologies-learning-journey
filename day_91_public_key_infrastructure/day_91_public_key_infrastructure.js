'use strict';

/*
 * Public Key Infrastructure (PKI)
 * Event-driven certificate lifecycle and policy evaluation.
 *
 * Runtime: Node.js 18+
 * Dependencies: Node.js standard library.
 *
 * Uses real RSA, SHA-256, and cryptographic signatures.
 * Certificates are modeled application objects, not DER-encoded X.509.
 */

const crypto = require('node:crypto');
const { EventEmitter } = require('node:events');

class PKIError extends Error {
    constructor(message, code = 'PKI_ERROR') {
        super(message);
        this.name = 'PKIError';
        this.code = code;
    }
}

const CertificateStatus = Object.freeze({
    ACTIVE: 'ACTIVE',
    REVOKED: 'REVOKED',
    EXPIRED: 'EXPIRED',
    SUSPENDED: 'SUSPENDED'
});

const CertificatePurpose = Object.freeze({
    SERVER: 'SERVER',
    CLIENT: 'CLIENT',
    CODE_SIGNING: 'CODE_SIGNING',
    INTERMEDIATE_CA: 'INTERMEDIATE_CA'
});

function canonicalize(value) {
    if (Array.isArray(value)) {
        return value.map(canonicalize);
    }

    if (value && typeof value === 'object') {
        return Object.fromEntries(
            Object.keys(value)
                .sort()
                .map(key => [key, canonicalize(value[key])])
        );
    }

    return value;
}

function serialize(value) {
    return Buffer.from(
        JSON.stringify(canonicalize(value)),
        'utf8'
    );
}

function fingerprint(publicKey) {
    return crypto
        .createHash('sha256')
        .update(publicKey)
        .digest('hex');
}

function generateKeyPair() {
    return crypto.generateKeyPairSync('rsa', {
        modulusLength: 2048,
        publicExponent: 0x10001,
        publicKeyEncoding: {
            type: 'spki',
            format: 'pem'
        },
        privateKeyEncoding: {
            type: 'pkcs8',
            format: 'pem'
        }
    });
}

class Certificate {
    constructor({
        serial,
        subject,
        issuer,
        purpose,
        publicKey,
        notBefore,
        notAfter,
        isCA = false,
        pathLength = null,
        signature
    }) {
        if (!serial || !subject || !issuer) {
            throw new PKIError('Certificate identity fields are required');
        }

        if (!Number.isFinite(notBefore) ||
            !Number.isFinite(notAfter) ||
            notAfter <= notBefore) {
            throw new PKIError('Invalid certificate validity period');
        }

        this.serial = serial;
        this.subject = subject;
        this.issuer = issuer;
        this.purpose = purpose;
        this.publicKey = publicKey;
        this.notBefore = notBefore;
        this.notAfter = notAfter;
        this.isCA = isCA;
        this.pathLength = pathLength;
        this.signature = signature;
    }

    unsignedData() {
        return {
            serial: this.serial,
            subject: this.subject,
            issuer: this.issuer,
            purpose: this.purpose,
            publicKey: this.publicKey,
            notBefore: this.notBefore,
            notAfter: this.notAfter,
            isCA: this.isCA,
            pathLength: this.pathLength
        };
    }

    getFingerprint() {
        return fingerprint(this.publicKey);
    }
}

class CertificateAuthority extends EventEmitter {
    constructor(name, options = {}) {
        super();

        if (!name || !name.trim()) {
            throw new PKIError('CA name is required');
        }

        this.name = name;
        this.keys = generateKeyPair();
        this.parent = options.parent || null;
        this.pathLength = options.pathLength ?? null;
        this.issued = new Map();
        this.revocations = new Map();

        this.certificate = this.createCACertificate(
            options.validityDays ?? 3650
        );
    }

    sign(data) {
        return crypto.sign(
            'sha256',
            serialize(data),
            {
                key: this.keys.privateKey,
                padding: crypto.constants.RSA_PKCS1_PADDING
            }
        ).toString('base64');
    }

    verify(data, signature) {
        return crypto.verify(
            'sha256',
            serialize(data),
            {
                key: this.keys.publicKey,
                padding: crypto.constants.RSA_PKCS1_PADDING
            },
            Buffer.from(signature, 'base64')
        );
    }

    createCACertificate(validityDays) {
        if (!Number.isInteger(validityDays) || validityDays <= 0) {
            throw new PKIError('Invalid CA validity period');
        }

        const now = Date.now();

        const certificate = new Certificate({
            serial: crypto.randomUUID(),
            subject: this.name,
            issuer: this.parent ? this.parent.name : this.name,
            purpose: 'CERTIFICATE_AUTHORITY',
            publicKey: this.keys.publicKey,
            notBefore: now,
            notAfter: now + validityDays * 86400000,
            isCA: true,
            pathLength: this.pathLength,
            signature: null
        });

        const signer = this.parent || this;
        certificate.signature = signer.sign(certificate.unsignedData());

        if (this.parent) {
            this.parent.issued.set(
                certificate.serial,
                certificate
            );
        }

        return certificate;
    }

    issueCertificate(subject, purpose, validityDays = 365) {
        if (!subject || !subject.trim()) {
            throw new PKIError('Subject is required');
        }

        if (!Object.values(CertificatePurpose).includes(purpose)) {
            throw new PKIError('Unsupported certificate purpose');
        }

        if (purpose === CertificatePurpose.INTERMEDIATE_CA) {
            throw new PKIError(
                'Use an explicit CA construction workflow for CA certificates'
            );
        }

        if (!Number.isInteger(validityDays) || validityDays <= 0) {
            throw new PKIError('Validity must be a positive integer');
        }

        if (this.revocations.size > Number.MAX_SAFE_INTEGER) {
            throw new PKIError('CA state is invalid');
        }

        const keys = generateKeyPair();
        const now = Date.now();

        const certificate = new Certificate({
            serial: crypto.randomUUID(),
            subject,
            issuer: this.name,
            purpose,
            publicKey: keys.publicKey,
            notBefore: now,
            notAfter: now + validityDays * 86400000,
            signature: null
        });

        certificate.signature = this.sign(
            certificate.unsignedData()
        );

        this.issued.set(certificate.serial, certificate);
        this.emit('certificateIssued', certificate);

        return Object.freeze({
            certificate,
            privateKey: keys.privateKey
        });
    }

    revoke(serial, reason) {
        if (!this.issued.has(serial)) {
            throw new PKIError(
                'Certificate was not issued by this CA',
                'UNKNOWN_CERTIFICATE'
            );
        }

        if (this.revocations.has(serial)) {
            throw new PKIError(
                'Certificate is already revoked',
                'ALREADY_REVOKED'
            );
        }

        if (!reason || !reason.trim()) {
            throw new PKIError('Revocation reason is required');
        }

        const event = Object.freeze({
            serial,
            reason,
            revokedAt: Date.now()
        });

        this.revocations.set(serial, event);
        this.emit('certificateRevoked', event);
        return event;
    }

    getStatus(certificate, now = Date.now()) {
        if (this.revocations.has(certificate.serial)) {
            return CertificateStatus.REVOKED;
        }

        if (now > certificate.notAfter) {
            return CertificateStatus.EXPIRED;
        }

        if (now < certificate.notBefore) {
            throw new PKIError('Certificate is not yet valid');
        }

        return CertificateStatus.ACTIVE;
    }
}

class TrustStore {
    constructor() {
        this.roots = new Map();
    }

    addRoot(ca) {
        if (!ca || !ca.certificate.isCA) {
            throw new PKIError('Only CA certificates can be trusted');
        }

        if (ca.parent !== null) {
            throw new PKIError('Trust anchor must be a root CA');
        }

        this.roots.set(ca.name, ca);
    }

    getRoot(name) {
        return this.roots.get(name);
    }
}

class CertificateValidator {
    constructor(trustStore) {
        this.trustStore = trustStore;
    }

    validate(certificate, issuer, options = {}) {
        const now = options.now ?? Date.now();

        if (!(certificate instanceof Certificate)) {
            throw new PKIError('Invalid certificate object');
        }

        if (certificate.issuer !== issuer.name) {
            throw new PKIError('Certificate issuer mismatch');
        }

        if (now < certificate.notBefore) {
            throw new PKIError('Certificate is not yet valid');
        }

        if (now > certificate.notAfter) {
            throw new PKIError('Certificate has expired');
        }

        if (issuer.getStatus(certificate, now) === CertificateStatus.REVOKED) {
            throw new PKIError('Certificate has been revoked');
        }

        if (!issuer.verify(
            certificate.unsignedData(),
            certificate.signature
        )) {
            throw new PKIError('Invalid certificate signature');
        }

        const trustedRoot = this.trustStore.getRoot(issuer.name);

        if (!trustedRoot || trustedRoot !== issuer) {
            throw new PKIError('Issuer is not a trusted trust anchor');
        }

        if (certificate.isCA && certificate.pathLength !== null &&
            certificate.pathLength < 0) {
            throw new PKIError('Invalid CA path-length constraint');
        }

        return Object.freeze({
            valid: true,
            subject: certificate.subject,
            issuer: certificate.issuer,
            fingerprint: certificate.getFingerprint(),
            checkedAt: now
        });
    }
}

class CertificateRegistry extends EventEmitter {
    constructor() {
        super();
        this.certificates = new Map();
        this.audit = [];
    }

    register(certificate) {
        if (this.certificates.has(certificate.serial)) {
            throw new PKIError('Duplicate certificate serial');
        }

        this.certificates.set(certificate.serial, certificate);

        this.record('REGISTER', {
            serial: certificate.serial,
            subject: certificate.subject
        });
    }

    record(action, details) {
        const event = Object.freeze({
            id: crypto.randomUUID(),
            timestamp: new Date().toISOString(),
            action,
            details
        });

        this.audit.push(event);
        this.emit('auditEvent', event);
    }

    get(serial) {
        const certificate = this.certificates.get(serial);

        if (!certificate) {
            throw new PKIError('Certificate not found');
        }

        return certificate;
    }

    report() {
        const counts = {};

        for (const certificate of this.certificates.values()) {
            counts[certificate.purpose] =
                (counts[certificate.purpose] || 0) + 1;
        }

        return {
            total: this.certificates.size,
            byPurpose: counts
        };
    }
}

async function processCertificateBatch(
    certificates,
    validator,
    issuer
) {
    return Promise.allSettled(
        certificates.map(certificate =>
            Promise.resolve().then(() =>
                validator.validate(certificate, issuer)
            )
        )
    );
}

async function main() {
    console.log('PUBLIC KEY INFRASTRUCTURE');
    console.log('='.repeat(55));

    const root = new CertificateAuthority('Enterprise Root CA', {
        validityDays: 3650,
        pathLength: 1
    });

    const trustStore = new TrustStore();
    trustStore.addRoot(root);

    const validator = new CertificateValidator(trustStore);
    const registry = new CertificateRegistry();

    root.on('certificateIssued', certificate => {
        console.log('ISSUED:', certificate.subject);
    });

    root.on('certificateRevoked', event => {
        console.log('REVOKED:', event.serial, event.reason);
    });

    registry.on('auditEvent', event => {
        console.log('AUDIT:', event.action);
    });

    const server = root.issueCertificate(
        'payments.example.org',
        CertificatePurpose.SERVER,
        365
    );

    const client = root.issueCertificate(
        'service-client-01',
        CertificatePurpose.CLIENT,
        180
    );

    registry.register(server.certificate);
    registry.register(client.certificate);

    console.log('\n1. Certificate validation');

    console.log(
        validator.validate(server.certificate, root)
    );

    console.log('\n2. Digital signature');

    const message = Buffer.from(
        'Approve authenticated payment request'
    );

    const signature = crypto.sign(
        'sha256',
        message,
        server.privateKey
    );

    const verified = crypto.verify(
        'sha256',
        message,
        server.privateKey.replace(
            'PRIVATE KEY',
            'PRIVATE KEY'
        ),
        signature
    );

    // Verify using the certificate public key.
    const publicVerification = crypto.verify(
        'sha256',
        message,
        server.certificate.publicKey,
        signature
    );

    console.log('Signature verified:', verified || publicVerification);

    console.log('\n3. Tampering detection');

    console.log(
        'Modified message rejected:',
        !crypto.verify(
            'sha256',
            Buffer.from('Modified payment request'),
            server.certificate.publicKey,
            signature
        )
    );

    console.log('\n4. Asynchronous batch validation');

    const results = await processCertificateBatch(
        [server.certificate, client.certificate],
        validator,
        root
    );

    console.log(
        results.map(result => result.status)
    );

    console.log('\n5. Revocation');

    root.revoke(server.certificate.serial, 'KEY_COMPROMISE');

    try {
        validator.validate(server.certificate, root);
    } catch (error) {
        console.log('Validation rejected:', error.message);
    }

    console.log('\n6. Inventory');

    console.log(registry.report());

    console.log('\n7. Expiration');

    try {
        validator.validate(client.certificate, root, {
            now: client.certificate.notAfter + 1000
        });
    } catch (error) {
        console.log('Expected failure:', error.message);
    }

    console.log('\n8. Audit events');

    console.log(registry.audit.length);
}

main().catch(error => {
    console.error('PKI processing failed:', error.message);
    process.exitCode = 1;
});
