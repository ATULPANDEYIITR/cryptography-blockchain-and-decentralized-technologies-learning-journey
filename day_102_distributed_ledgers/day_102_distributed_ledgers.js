'use strict';

/*
 * Distributed Ledger Network
 *
 * Node.js implementation featuring:
 * - Event-driven transaction processing.
 * - SHA-256 block integrity.
 * - HMAC-SHA256 transaction authentication.
 * - Asynchronous proof-of-work mining.
 * - Transaction mempool management.
 * - Independent network nodes.
 * - Fork detection and longest-valid-chain synchronization.
 * - JSON persistence.
 *
 * This is a permissioned educational simulation.
 */

const crypto = require('node:crypto');
const fs = require('node:fs/promises');
const { EventEmitter } = require('node:events');

class LedgerError extends Error {}
class ValidationError extends LedgerError {}
class ConsensusError extends LedgerError {}

const canonical = value => JSON.stringify(value);

const sha256 = value =>
    crypto.createHash('sha256').update(value).digest('hex');

class IdentityRegistry {
    #keys = new Map();

    register(identity, secret) {
        if (
            typeof identity !== 'string' ||
            !identity.trim() ||
            identity.length > 100
        ) {
            throw new ValidationError('Invalid identity');
        }

        if (
            typeof secret !== 'string' ||
            Buffer.byteLength(secret) < 16
        ) {
            throw new ValidationError('Secret must contain 16 bytes');
        }

        if (this.#keys.has(identity)) {
            throw new ValidationError('Identity already registered');
        }

        this.#keys.set(identity, Buffer.from(secret));
    }

    sign(identity, payload) {
        const key = this.#keys.get(identity);

        if (!key) {
            throw new ValidationError('Unknown identity');
        }

        return crypto
            .createHmac('sha256', key)
            .update(canonical(payload))
            .digest('hex');
    }

    verify(transaction) {
        const key = this.#keys.get(transaction.sender);

        if (!key) return false;

        const payload = {
            id: transaction.id,
            sender: transaction.sender,
            receiver: transaction.receiver,
            amount: transaction.amount,
            nonce: transaction.nonce,
            timestamp: transaction.timestamp
        };

        const expected = Buffer.from(
            this.sign(transaction.sender, payload),
            'hex'
        );

        let actual;

        try {
            actual = Buffer.from(transaction.signature, 'hex');
        } catch {
            return false;
        }

        return (
            actual.length === expected.length &&
            crypto.timingSafeEqual(actual, expected)
        );
    }
}

class LedgerNode extends EventEmitter {
    constructor({
        nodeId,
        registry,
        difficulty = 3,
        maximumTransactions = 100
    }) {
        super();

        if (!nodeId || !registry) {
            throw new ValidationError('Node configuration is incomplete');
        }

        if (!Number.isInteger(difficulty) || difficulty < 1 || difficulty > 5) {
            throw new ValidationError('Difficulty must be between 1 and 5');
        }

        if (!Number.isInteger(maximumTransactions) || maximumTransactions < 1) {
            throw new ValidationError('Invalid transaction capacity');
        }

        this.nodeId = nodeId;
        this.registry = registry;
        this.difficulty = difficulty;
        this.maximumTransactions = maximumTransactions;

        this.chain = [];
        this.mempool = new Map();
        this.confirmed = new Set();
        this.balances = new Map();
        this.mining = false;

        this.#initialize();
    }

    #initialize() {
        const genesis = {
            index: 0,
            timestamp: 0,
            transactions: [],
            previousHash: '0'.repeat(64),
            nonce: 0
        };

        genesis.hash = this.#calculateHash(genesis);
        this.chain.push(Object.freeze(genesis));
    }

    #calculateHash(block) {
        const data = {
            index: block.index,
            timestamp: block.timestamp,
            transactions: block.transactions,
            previousHash: block.previousHash,
            nonce: block.nonce
        };

        return sha256(canonical(data));
    }

    get head() {
        return this.chain[this.chain.length - 1];
    }

    createTransaction(sender, receiver, amount, nonce) {
        if (
            typeof amount !== 'number' ||
            !Number.isSafeInteger(amount) ||
            amount <= 0
        ) {
            throw new ValidationError('Amount must be a positive safe integer');
        }

        if (
            !sender ||
            !receiver ||
            sender === receiver ||
            !Number.isInteger(nonce) ||
            nonce < 0
        ) {
            throw new ValidationError('Invalid transaction parameters');
        }

        const payload = {
            id: crypto.randomUUID(),
            sender,
            receiver,
            amount,
            nonce,
            timestamp: Date.now()
        };

        return Object.freeze({
            ...payload,
            signature: this.registry.sign(sender, payload)
        });
    }

    #confirmedNonce(identity) {
        return this.chain.slice(1).reduce(
            (count, block) =>
                count + block.transactions.filter(
                    tx => tx.sender === identity
                ).length,
            0
        );
    }

    submit(transaction) {
        if (!this.registry.verify(transaction)) {
            throw new ValidationError('Transaction authentication failed');
        }

        if (
            this.confirmed.has(transaction.id) ||
            this.mempool.has(transaction.id)
        ) {
            throw new ValidationError('Duplicate transaction');
        }

        if (transaction.timestamp > Date.now() + 60000) {
            throw new ValidationError('Future transaction timestamp');
        }

        const senderPending = [
            ...this.mempool.values()
        ].filter(tx => tx.sender === transaction.sender);

        const expectedNonce =
            this.#confirmedNonce(transaction.sender) +
            senderPending.length;

        if (transaction.nonce !== expectedNonce) {
            throw new ValidationError('Invalid transaction nonce');
        }

        const reserved = senderPending.reduce(
            (total, tx) => total + tx.amount,
            0
        );

        const available =
            (this.balances.get(transaction.sender) || 0) - reserved;

        if (available < transaction.amount) {
            throw new ValidationError('Insufficient balance');
        }

        this.mempool.set(transaction.id, transaction);

        this.emit('transaction:accepted', {
            nodeId: this.nodeId,
            transactionId: transaction.id
        });
    }

    #validateTransactions(transactions) {
        const balances = new Map(this.balances);
        const nonces = new Map();

        for (const block of this.chain.slice(1)) {
            for (const tx of block.transactions) {
                nonces.set(
                    tx.sender,
                    (nonces.get(tx.sender) || 0) + 1
                );
            }
        }

        const seen = new Set();

        for (const tx of transactions) {
            if (
                seen.has(tx.id) ||
                this.confirmed.has(tx.id) ||
                !this.registry.verify(tx)
            ) {
                throw new ValidationError('Invalid or duplicate transaction');
            }

            seen.add(tx.id);

            const expected = nonces.get(tx.sender) || 0;

            if (tx.nonce !== expected) {
                throw new ValidationError('Invalid nonce');
            }

            const senderBalance = balances.get(tx.sender) || 0;

            if (senderBalance < tx.amount || tx.amount <= 0) {
                throw new ValidationError('Insufficient funds or invalid amount');
            }

            balances.set(tx.sender, senderBalance - tx.amount);

            balances.set(
                tx.receiver,
                (balances.get(tx.receiver) || 0) + tx.amount
            );

            nonces.set(tx.sender, expected + 1);
        }

        return balances;
    }

    async mine() {
        if (this.mining) {
            throw new LedgerError('Mining already in progress');
        }

        if (this.mempool.size === 0) {
            throw new LedgerError('Mempool is empty');
        }

        this.mining = true;

        try {
            const transactions = [
                ...this.mempool.values()
            ].slice(0, this.maximumTransactions);

            const newBalances = this.#validateTransactions(transactions);

            const block = {
                index: this.chain.length,
                timestamp: Date.now(),
                transactions,
                previousHash: this.head.hash,
                nonce: 0
            };

            const target = '0'.repeat(this.difficulty);

            while (true) {
                block.hash = this.#calculateHash(block);

                if (block.hash.startsWith(target)) break;

                block.nonce++;

                // Yield to the event loop to avoid monopolizing execution.
                if (block.nonce % 10000 === 0) {
                    await new Promise(resolve => setImmediate(resolve));
                }
            }

            if (block.hash !== this.#calculateHash(block)) {
                throw new LedgerError('Block hash verification failed');
            }

            this.chain.push(Object.freeze(block));
            this.balances = newBalances;

            for (const tx of transactions) {
                this.confirmed.add(tx.id);
                this.mempool.delete(tx.id);
            }

            this.emit('block:committed', {
                nodeId: this.nodeId,
                blockIndex: block.index,
                blockHash: block.hash
            });

            return block;
        } finally {
            this.mining = false;
        }
    }

    validateChain(candidate = this.chain) {
        if (!Array.isArray(candidate) || candidate.length === 0) {
            return false;
        }

        const balances = new Map();
        const nonces = new Map();
        const seen = new Set();

        for (let i = 0; i < candidate.length; i++) {
            const block = candidate[i];

            if (
                block.index !== i ||
                this.#calculateHash(block) !== block.hash
            ) {
                return false;
            }

            if (i === 0) {
                if (
                    block.previousHash !== '0'.repeat(64) ||
                    block.transactions.length !== 0 ||
                    block.timestamp !== 0
                ) return false;

                continue;
            }

            if (
                block.previousHash !== candidate[i - 1].hash ||
                !block.hash.startsWith('0'.repeat(this.difficulty)) ||
                block.transactions.length > this.maximumTransactions
            ) {
                return false;
            }

            for (const tx of block.transactions) {
                if (
                    seen.has(tx.id) ||
                    !this.registry.verify(tx) ||
                    tx.amount <= 0 ||
                    tx.sender === tx.receiver
                ) {
                    return false;
                }

                const expected = nonces.get(tx.sender) || 0;

                if (tx.nonce !== expected) return false;

                const senderBalance = balances.get(tx.sender) || 0;

                if (senderBalance < tx.amount) return false;

                balances.set(tx.sender, senderBalance - tx.amount);

                balances.set(
                    tx.receiver,
                    (balances.get(tx.receiver) || 0) + tx.amount
                );

                nonces.set(tx.sender, expected + 1);
                seen.add(tx.id);
            }
        }

        return true;
    }

    synchronize(candidate) {
        if (candidate.length <= this.chain.length) return false;

        if (!this.validateChain(candidate)) {
            throw new ConsensusError('Candidate chain is invalid');
        }

        const balances = new Map();

        for (const block of candidate.slice(1)) {
            for (const tx of block.transactions) {
                balances.set(
                    tx.sender,
                    (balances.get(tx.sender) || 0) - tx.amount
                );

                balances.set(
                    tx.receiver,
                    (balances.get(tx.receiver) || 0) + tx.amount
                );
            }
        }

        this.chain = candidate.map(block =>
            Object.freeze({
                ...block,
                transactions: [...block.transactions]
            })
        );

        this.balances = balances;
        this.confirmed = new Set(
            candidate.flatMap(block =>
                block.transactions.map(tx => tx.id)
            )
        );

        for (const id of this.confirmed) {
            this.mempool.delete(id);
        }

        this.emit('chain:synchronized', {
            nodeId: this.nodeId,
            height: this.chain.length - 1
        });

        return true;
    }

    async save(filepath) {
        const temporary = `${filepath}.${crypto.randomUUID()}.tmp`;

        const payload = {
            nodeId: this.nodeId,
            difficulty: this.difficulty,
            maximumTransactions: this.maximumTransactions,
            chain: this.chain
        };

        try {
            await fs.writeFile(
                temporary,
                JSON.stringify(payload),
                { flag: 'wx', mode: 0o600 }
            );

            await fs.rename(temporary, filepath);
        } catch (error) {
            await fs.rm(temporary, { force: true }).catch(() => {});
            throw error;
        }
    }
}

class LedgerNetwork {
    constructor(nodes) {
        if (!Array.isArray(nodes) || nodes.length === 0) {
            throw new ValidationError('Network requires nodes');
        }

        this.nodes = nodes;
    }

    synchronize() {
        const validNodes = this.nodes.filter(
            node => node.validateChain()
        );

        if (validNodes.length === 0) {
            throw new ConsensusError('No valid nodes available');
        }

        // Longest valid chain, followed by deterministic hash tie-break.
        validNodes.sort((a, b) => {
            if (a.chain.length !== b.chain.length) {
                return b.chain.length - a.chain.length;
            }

            return a.head.hash.localeCompare(b.head.hash);
        });

        const leader = validNodes[0];
        let updated = 0;

        for (const node of validNodes.slice(1)) {
            if (node.synchronize(leader.chain)) updated++;
        }

        return updated;
    }
}

async function main() {
    const registry = new IdentityRegistry();

    registry.register('BANK_A', 'bank-a-secret-key-2026');
    registry.register('BANK_B', 'bank-b-secret-key-2026');
    registry.register('BANK_C', 'bank-c-secret-key-2026');

    const nodeA = new LedgerNode({
        nodeId: 'NODE_A',
        registry,
        difficulty: 2
    });

    const nodeB = new LedgerNode({
        nodeId: 'NODE_B',
        registry,
        difficulty: 2
    });

    nodeA.balances.set('BANK_A', 1000);
    nodeA.balances.set('BANK_B', 500);
    nodeA.balances.set('BANK_C', 100);

    nodeB.balances = new Map(nodeA.balances);

    nodeA.on('transaction:accepted', event => {
        console.log('Transaction accepted:', event.transactionId);
    });

    nodeA.on('block:committed', event => {
        console.log('Block committed:', event.blockIndex);
    });

    nodeB.on('chain:synchronized', event => {
        console.log('Node synchronized:', event.nodeId);
    });

    const first = nodeA.createTransaction(
        'BANK_A', 'BANK_B', 150, 0
    );

    const second = nodeA.createTransaction(
        'BANK_B', 'BANK_C', 50, 0
    );

    nodeA.submit(first);
    nodeA.submit(second);

    await nodeA.mine();

    const network = new LedgerNetwork([nodeA, nodeB]);
    const synchronized = network.synchronize();

    if (!nodeA.validateChain() || !nodeB.validateChain()) {
        throw new LedgerError('Ledger integrity verification failed');
    }

    const forged = {
        ...first,
        id: crypto.randomUUID(),
        amount: 999999,
        signature: 'invalid'
    };

    try {
        nodeA.submit(forged);
        throw new Error('Forged transaction was unexpectedly accepted');
    } catch (error) {
        if (!(error instanceof ValidationError)) throw error;
        console.log('Forged transaction rejected:', error.message);
    }

    console.log('\nDISTRIBUTED LEDGER REPORT');
    console.log('Blocks:', nodeA.chain.length);
    console.log('Confirmed transactions:', nodeA.confirmed.size);
    console.log('Valid chain:', nodeA.validateChain());
    console.log('Nodes synchronized:', synchronized);
    console.log('Balances:', Object.fromEntries(nodeA.balances));

    await nodeA.save('distributed-ledger.json');
    console.log('Ledger persisted successfully');
}

main().catch(error => {
    console.error('Ledger failure:', error.message);
    process.exitCode = 1;
});
