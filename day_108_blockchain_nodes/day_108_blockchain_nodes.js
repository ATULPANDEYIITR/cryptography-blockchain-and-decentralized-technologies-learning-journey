"use strict";

/**
 * Educational blockchain-node network.
 * Each peer validates a block against its own local chain before accepting it.
 */

const crypto = require("node:crypto");

function blockHash(height, previousHash, data) {
    const canonical = JSON.stringify({
        height,
        previous_hash: previousHash,
        data
    });
    return crypto.createHash("sha256").update(canonical, "utf8").digest("hex");
}

function createBlock(height, previousHash, data) {
    if (!Number.isSafeInteger(height) || height < 0 || typeof data !== "string") {
        throw new TypeError("Invalid block height or data.");
    }
    return Object.freeze({
        height,
        previousHash,
        data,
        hash: blockHash(height, previousHash, data)
    });
}

class BlockchainNode {
    constructor(nodeId, genesis) {
        if (typeof nodeId !== "string" || !nodeId.trim()) {
            throw new TypeError("Node identifier cannot be empty.");
        }
        if (!genesis || genesis.height !== 0) {
            throw new Error("A node must begin with a trusted genesis block.");
        }
        this.nodeId = nodeId;
        this.chain = [genesis];
        this.peers = new Set();
    }

    get tip() {
        return this.chain[this.chain.length - 1];
    }

    validateChain() {
        for (let i = 0; i < this.chain.length; i += 1) {
            const block = this.chain[i];
            if (block.hash !== blockHash(block.height, block.previousHash, block.data)) {
                return false;
            }
            if (i === 0) {
                if (block.height !== 0 || block.previousHash !== "0".repeat(64)) return false;
            } else {
                const parent = this.chain[i - 1];
                if (block.height !== parent.height + 1 ||
                    block.previousHash !== parent.hash) return false;
            }
        }
        return true;
    }

    acceptBlock(candidate) {
        if (!candidate || candidate.height !== this.tip.height + 1) return false;
        if (candidate.previousHash !== this.tip.hash) return false;
        if (candidate.hash !== blockHash(
            candidate.height, candidate.previousHash, candidate.data
        )) return false;
        this.chain.push(candidate);
        return true;
    }
}

class NodeNetwork {
    constructor() {
        this.nodes = new Map();
    }

    register(node) {
        if (this.nodes.has(node.nodeId)) {
            throw new Error(`Node already exists: ${node.nodeId}`);
        }
        this.nodes.set(node.nodeId, node);
    }

    connect(firstId, secondId) {
        if (firstId === secondId) throw new Error("Self-peering is not allowed.");
        const first = this.nodes.get(firstId);
        const second = this.nodes.get(secondId);
        if (!first || !second) throw new Error("Both peers must be registered.");
        first.peers.add(secondId);
        second.peers.add(firstId);
    }

    relay(senderId, block) {
        const sender = this.nodes.get(senderId);
        if (!sender) throw new Error("Unknown sender.");
        const result = {};
        for (const peerId of [...sender.peers].sort()) {
            result[peerId] = this.nodes.get(peerId).acceptBlock(block);
        }
        return result;
    }
}

function main() {
    const zeroHash = "0".repeat(64);
    const genesis = createBlock(0, zeroHash, "genesis");
    const network = new NodeNetwork();

    for (const id of ["node-A", "node-B", "node-C"]) {
        network.register(new BlockchainNode(id, genesis));
    }
    network.connect("node-A", "node-B");
    network.connect("node-A", "node-C");

    const next = createBlock(1, genesis.hash, "transaction batch 001");
    const senderAccepted = network.nodes.get("node-A").acceptBlock(next);
    const peers = senderAccepted ? network.relay("node-A", next) : {};

    console.log(JSON.stringify({
        senderAccepted,
        peerResults: peers,
        nodeHeights: Object.fromEntries(
            [...network.nodes].map(([id, node]) => [id, node.tip.height])
        ),
        allChainsValid: [...network.nodes.values()].every(node => node.validateChain())
    }, null, 2));
}

main();
