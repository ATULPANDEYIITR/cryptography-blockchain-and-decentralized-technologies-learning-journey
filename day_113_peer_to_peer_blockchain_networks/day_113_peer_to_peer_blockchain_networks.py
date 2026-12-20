#!/usr/bin/env python3
"""Day 113: bounded gossip message propagation in a peer-to-peer network."""
from dataclasses import dataclass
import hashlib
import json
from collections import deque
from typing import Dict, Set


@dataclass(frozen=True)
class Message:
    message_id: str
    sender: str
    payload: str
    ttl: int

    @classmethod
    def create(cls, sender: str, payload: str, ttl: int):
        if not sender or not payload or ttl < 0:
            raise ValueError("Sender, payload, and non-negative TTL are required.")
        canonical = json.dumps([sender, payload], separators=(",", ":"))
        return cls(hashlib.sha256(canonical.encode()).hexdigest(), sender, payload, ttl)


class P2PNetwork:
    def __init__(self):
        self.peers: Dict[str, Set[str]] = {}
        self.seen: Dict[str, Set[str]] = {}

    def add_node(self, node_id: str):
        if not node_id or node_id in self.peers:
            raise ValueError("Node identifier must be unique and non-empty.")
        self.peers[node_id] = set()
        self.seen[node_id] = set()

    def connect(self, a: str, b: str):
        if a == b or a not in self.peers or b not in self.peers:
            raise ValueError("Invalid peer connection.")
        self.peers[a].add(b)
        self.peers[b].add(a)

    def gossip(self, origin: str, message: Message):
        if origin not in self.peers:
            raise KeyError("Unknown origin node.")
        queue = deque([(origin, message, None)])
        received = set()
        while queue:
            node, current, sender = queue.popleft()
            if current.message_id in self.seen[node] or current.ttl < 0:
                continue
            self.seen[node].add(current.message_id)
            received.add(node)
            if current.ttl == 0:
                continue
            for peer in sorted(self.peers[node]):
                if peer != sender:
                    forwarded = Message(current.message_id, node,
                                        current.payload, current.ttl - 1)
                    queue.append((peer, forwarded, node))
        return sorted(received)


def main():
    network = P2PNetwork()
    for node in ("A", "B", "C", "D", "E"):
        network.add_node(node)
    for edge in (("A", "B"), ("A", "C"), ("B", "D"), ("C", "D"), ("D", "E")):
        network.connect(*edge)
    message = Message.create("A", "new-block:height-42", ttl=3)
    print("first delivery:", network.gossip("A", message))
    print("duplicate delivery:", network.gossip("A", message))


if __name__ == "__main__":
    main()
