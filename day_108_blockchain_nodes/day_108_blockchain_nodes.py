#!/usr/bin/env python3
"""Educational blockchain-node network with local block validation and relay."""

from __future__ import annotations

from dataclasses import dataclass, field
import hashlib
import json
from typing import Dict, List, Set


def digest_block(height: int, previous_hash: str, data: str) -> str:
    """Hash a stable JSON representation so field order cannot change the digest."""
    payload = json.dumps(
        {"height": height, "previous_hash": previous_hash, "data": data},
        sort_keys=True,
        separators=(",", ":"),
    ).encode("utf-8")
    return hashlib.sha256(payload).hexdigest()


@dataclass(frozen=True)
class Block:
    height: int
    previous_hash: str
    data: str
    block_hash: str

    @classmethod
    def create(cls, height: int, previous_hash: str, data: str) -> "Block":
        if height < 0 or not isinstance(data, str):
            raise ValueError("Invalid block height or data.")
        return cls(height, previous_hash, data,
                   digest_block(height, previous_hash, data))


@dataclass
class BlockchainNode:
    node_id: str
    chain: List[Block]
    peers: Set[str] = field(default_factory=set)

    def __post_init__(self) -> None:
        if not self.node_id.strip():
            raise ValueError("Node identifier cannot be empty.")
        if not self.chain:
            raise ValueError("A node must start from a trusted genesis block.")
        if not self.validate_chain():
            raise ValueError("Initial chain is invalid.")

    @property
    def tip(self) -> Block:
        return self.chain[-1]

    def validate_chain(self) -> bool:
        for index, block in enumerate(self.chain):
            if block.block_hash != digest_block(
                block.height, block.previous_hash, block.data
            ):
                return False
            if index == 0:
                if block.height != 0 or block.previous_hash != "0" * 64:
                    return False
            else:
                parent = self.chain[index - 1]
                if block.height != parent.height + 1:
                    return False
                if block.previous_hash != parent.block_hash:
                    return False
        return True

    def accept_block(self, candidate: Block) -> bool:
        """Validate against this node's own tip before changing local state."""
        if candidate.height != self.tip.height + 1:
            return False
        if candidate.previous_hash != self.tip.block_hash:
            return False
        if candidate.block_hash != digest_block(
            candidate.height, candidate.previous_hash, candidate.data
        ):
            return False
        self.chain.append(candidate)
        return True


class NodeNetwork:
    def __init__(self) -> None:
        self.nodes: Dict[str, BlockchainNode] = {}

    def register(self, node: BlockchainNode) -> None:
        if node.node_id in self.nodes:
            raise ValueError(f"Node already exists: {node.node_id}")
        self.nodes[node.node_id] = node

    def connect(self, first: str, second: str) -> None:
        if first == second:
            raise ValueError("A node cannot be its own peer.")
        if first not in self.nodes or second not in self.nodes:
            raise KeyError("Both peers must be registered.")
        self.nodes[first].peers.add(second)
        self.nodes[second].peers.add(first)

    def relay(self, sender_id: str, block: Block) -> Dict[str, bool]:
        if sender_id not in self.nodes:
            raise KeyError("Unknown sender node.")
        outcomes = {}
        for peer_id in sorted(self.nodes[sender_id].peers):
            peer = self.nodes[peer_id]
            outcomes[peer_id] = peer.accept_block(block)
        return outcomes


def main() -> None:
    genesis = Block.create(0, "0" * 64, "genesis")
    network = NodeNetwork()

    for node_id in ("node-A", "node-B", "node-C"):
        network.register(BlockchainNode(node_id, [genesis]))

    network.connect("node-A", "node-B")
    network.connect("node-A", "node-C")

    candidate = Block.create(1, genesis.block_hash, "transaction batch 001")
    accepted = network.nodes["node-A"].accept_block(candidate)
    relayed = network.relay("node-A", candidate) if accepted else {}

    print(json.dumps({
        "sender_accepted": accepted,
        "peer_results": relayed,
        "node_heights": {
            node_id: node.tip.height
            for node_id, node in sorted(network.nodes.items())
        },
        "all_chains_valid": all(node.validate_chain()
                                for node in network.nodes.values()),
    }, indent=2))


if __name__ == "__main__":
    main()
