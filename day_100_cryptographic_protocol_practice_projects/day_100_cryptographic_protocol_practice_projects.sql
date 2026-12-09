/*
 * Cryptographic Protocols Practice Project
 * PostgreSQL 15+
 *
 * Relational model for authenticated protocol execution.
 *
 * Includes:
 * - Principals and cryptographic credentials
 * - Protocol definitions and versions
 * - Handshake sessions
 * - Nonce registration and replay prevention
 * - Transcript hashes
 * - Key confirmation decisions
 * - Authenticated message records
 * - Sequence-number enforcement
 * - Protocol audit events
 * - Session lifecycle enforcement
 * - Reporting and validation
 *
 * Security design:
 * - Secret keys are never stored in plaintext.
 * - Credential fingerprints identify registered credentials.
 * - Session keys remain outside the database.
 * - Message payloads are represented by hashes and metadata.
 * - SQL functions enforce workflow consistency.
 *
 * The schema records authenticated message metadata.
 * It does not implement cryptographic algorithms inside PostgreSQL.
 */

BEGIN;

CREATE SCHEMA IF NOT EXISTS crypto_lab;

SET search_path TO crypto_lab, public;

CREATE EXTENSION IF NOT EXISTS pgcrypto;

CREATE TYPE principal_role AS ENUM (
    'CLIENT',
    'SERVER',
    'AUDITOR',
    'ADMINISTRATOR'
);

CREATE TYPE session_state AS ENUM (
    'NEW',
    'NEGOTIATING',
    'ESTABLISHED',
    'FAILED',
    'CLOSED'
);

CREATE TYPE handshake_stage AS ENUM (
    'CLIENT_HELLO',
    'SERVER_HELLO',
    'CLIENT_FINISHED',
    'SERVER_FINISHED'
);

CREATE TYPE verification_result AS ENUM (
    'PENDING',
    'VERIFIED',
    'REJECTED'
);

CREATE TYPE record_direction AS ENUM (
    'CLIENT_TO_SERVER',
    'SERVER_TO_CLIENT'
);

CREATE TYPE audit_severity AS ENUM (
    'INFO',
    'WARNING',
    'ERROR',
    'CRITICAL'
);

-- Protocol definitions are versioned independently.
CREATE TABLE protocols (
    protocol_id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    protocol_name VARCHAR(100) NOT NULL,
    protocol_version VARCHAR(30) NOT NULL,
    hash_algorithm VARCHAR(30) NOT NULL,
    key_derivation_algorithm VARCHAR(50) NOT NULL,
    authentication_method VARCHAR(50) NOT NULL,
    provides_confidentiality BOOLEAN NOT NULL DEFAULT FALSE,
    enabled BOOLEAN NOT NULL DEFAULT TRUE,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),

    CONSTRAINT uq_protocol_version
        UNIQUE (protocol_name, protocol_version),

    CONSTRAINT ck_protocol_hash
        CHECK (hash_algorithm IN ('SHA-256', 'SHA-384', 'SHA-512')),

    CONSTRAINT ck_protocol_kdf
        CHECK (key_derivation_algorithm IN ('HKDF-SHA256', 'HKDF-SHA384'))
);

-- Principals represent clients, servers and governance identities.
CREATE TABLE principals (
    principal_id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    principal_name VARCHAR(128) NOT NULL UNIQUE,
    role principal_role NOT NULL,
    active BOOLEAN NOT NULL DEFAULT TRUE,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),

    CONSTRAINT ck_principal_name
        CHECK (principal_name ~ '^[A-Za-z0-9_.-]{1,128}$')
);

-- Store credential metadata, never plaintext pre-shared keys.
CREATE TABLE credentials (
    credential_id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    principal_id BIGINT NOT NULL
        REFERENCES principals(principal_id),
    credential_fingerprint BYTEA NOT NULL,
    fingerprint_algorithm VARCHAR(30) NOT NULL DEFAULT 'SHA-256',
    valid_from TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    valid_until TIMESTAMPTZ,
    revoked_at TIMESTAMPTZ,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),

    CONSTRAINT uq_credential_fingerprint
        UNIQUE (credential_fingerprint),

    CONSTRAINT ck_credential_fingerprint_length
        CHECK (octet_length(credential_fingerprint) = 32),

    CONSTRAINT ck_credential_dates
        CHECK (
            valid_until IS NULL
            OR valid_until > valid_from
        ),

    CONSTRAINT ck_revocation_date
        CHECK (
            revoked_at IS NULL
            OR revoked_at >= valid_from
        )
);

CREATE INDEX idx_credentials_principal_active
    ON credentials(principal_id, valid_from, valid_until)
    WHERE revoked_at IS NULL;

CREATE TABLE protocol_permissions (
    permission_id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    protocol_id BIGINT NOT NULL REFERENCES protocols(protocol_id),
    client_id BIGINT NOT NULL REFERENCES principals(principal_id),
    server_id BIGINT NOT NULL REFERENCES principals(principal_id),
    enabled BOOLEAN NOT NULL DEFAULT TRUE,

    CONSTRAINT uq_protocol_permission
        UNIQUE (protocol_id, client_id, server_id),

    CONSTRAINT ck_distinct_principals
        CHECK (client_id <> server_id)
);

CREATE TABLE protocol_sessions (
    session_id UUID PRIMARY KEY DEFAULT gen_random_uuid(),

    protocol_id BIGINT NOT NULL REFERENCES protocols(protocol_id),
    client_id BIGINT NOT NULL REFERENCES principals(principal_id),
    server_id BIGINT NOT NULL REFERENCES principals(principal_id),

    client_credential_id BIGINT NOT NULL
        REFERENCES credentials(credential_id),

    server_credential_id BIGINT
        REFERENCES credentials(credential_id),

    state session_state NOT NULL DEFAULT 'NEW',

    client_nonce BYTEA,
    server_nonce BYTEA,

    transcript_hash BYTEA,

    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    established_at TIMESTAMPTZ,
    closed_at TIMESTAMPTZ,

    failure_reason VARCHAR(500),

    CONSTRAINT ck_session_participants
        CHECK (client_id <> server_id),

    CONSTRAINT ck_nonce_lengths
        CHECK (
            (client_nonce IS NULL OR octet_length(client_nonce) = 32)
            AND
            (server_nonce IS NULL OR octet_length(server_nonce) = 32)
        ),

    CONSTRAINT ck_transcript_hash
        CHECK (
            transcript_hash IS NULL
            OR octet_length(transcript_hash) = 32
        ),

    CONSTRAINT ck_established_timestamp
        CHECK (
            state NOT IN ('ESTABLISHED', 'CLOSED')
            OR established_at IS NOT NULL
        ),

    CONSTRAINT ck_closed_timestamp
        CHECK (
            state <> 'CLOSED'
            OR closed_at IS NOT NULL
        ),

    CONSTRAINT ck_failed_reason
        CHECK (
            state <> 'FAILED'
            OR failure_reason IS NOT NULL
        )
);

CREATE INDEX idx_sessions_client_created
    ON protocol_sessions(client_id, created_at DESC);

CREATE INDEX idx_sessions_server_state
    ON protocol_sessions(server_id, state, created_at DESC);

CREATE INDEX idx_sessions_established
    ON protocol_sessions(established_at DESC)
    WHERE state = 'ESTABLISHED';

-- Nonce records provide persistent replay detection.
CREATE TABLE nonce_registry (
    nonce_id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    principal_id BIGINT NOT NULL REFERENCES principals(principal_id),
    protocol_id BIGINT NOT NULL REFERENCES protocols(protocol_id),
    nonce BYTEA NOT NULL,
    nonce_hash BYTEA GENERATED ALWAYS AS (
        digest(nonce, 'sha256')
    ) STORED,
    registered_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    expires_at TIMESTAMPTZ,

    CONSTRAINT ck_nonce_size
        CHECK (octet_length(nonce) = 32),

    CONSTRAINT ck_nonce_hash_size
        CHECK (octet_length(nonce_hash) = 32),

    CONSTRAINT uq_principal_protocol_nonce
        UNIQUE (principal_id, protocol_id, nonce_hash),

    CONSTRAINT ck_nonce_expiry
        CHECK (expires_at IS NULL OR expires_at > registered_at)
);

CREATE INDEX idx_nonce_expiration
    ON nonce_registry(expires_at)
    WHERE expires_at IS NOT NULL;

CREATE TABLE handshake_messages (
    message_id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    session_id UUID NOT NULL
