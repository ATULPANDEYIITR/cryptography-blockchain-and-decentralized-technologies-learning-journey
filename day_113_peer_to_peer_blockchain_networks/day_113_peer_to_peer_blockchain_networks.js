"use strict";

/** Day 113: P2P gossip simulation with TTL and duplicate-message suppression. */
const crypto = require("node:crypto");

function createMessage(sender, payload, ttl) {
    if (!sender || !payload || !Number.isInteger(ttl) || ttl < 0)
        throw new Error("Sender, payload, and non-negative TTL are required.");
    const id = crypto.createHash("sha256")
        .update(JSON.stringify([sender, payload])).digest("hex");
    return Object.freeze({ id, sender, payload, ttl });
}

class P2PNetwork {
    constructor() {
        this.peers = new Map();
        this.seen = new Map();
    }
    addNode(id) {
        if (!id || this.peers.has(id)) throw new Error("Node ID must be unique.");
        this.peers.set(id, new Set());
        this.seen.set(id, new Set());
    }
    connect(a, b) {
        if (a === b || !this.peers.has(a) || !this.peers.has(b))
            throw new Error("Invalid peer connection.");
        this.peers.get(a).add(b);
        this.peers.get(b).add(a);
    }
    gossip(origin, message) {
        if (!this.peers.has(origin)) throw new Error("Unknown origin.");
        const queue = [{ node: origin, message, sender: null }];
        const received = new Set();
        while (queue.length) {
            const item = queue.shift();
            const known = this.seen.get(item.node);
            if (known.has(item.message.id) || item.message.ttl < 0) continue;
            known.add(item.message.id);
            received.add(item.node);
            if (item.message.ttl === 0) continue;
            for (const peer of [...this.peers.get(item.node)].sort()) {
                if (peer === item.sender) continue;
                queue.push({
                    node: peer,
                    sender: item.node,
                    message: { ...item.message, sender: item.node,
                        ttl: item.message.ttl - 1 }
                });
            }
        }
        return [...received].sort();
    }
}

const network = new P2PNetwork();
["A", "B", "C", "D", "E"].forEach(id => network.addNode(id));
[["A", "B"], ["A", "C"], ["B", "D"], ["C", "D"], ["D", "E"]]
    .forEach(edge => network.connect(...edge));
const message = createMessage("A", "new-block:height-42", 3);
console.log("first delivery:", network.gossip("A", message));
console.log("duplicate delivery:", network.gossip("A", message));
