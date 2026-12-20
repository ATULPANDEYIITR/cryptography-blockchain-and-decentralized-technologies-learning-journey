// Java 17 educational blockchain-node network.
// Compile: javac day_108_blockchain_nodes.java
// Run:     java day_108_blockchain_nodes

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.*;

public class day_108_blockchain_nodes {
    record Block(int height, String previousHash, String data, String hash) {
        static Block create(int height, String previousHash, String data) {
            if (height < 0 || previousHash == null || data == null)
                throw new IllegalArgumentException("Invalid block fields.");
            return new Block(height, previousHash, data,
                    digest(height + "|" + previousHash + "|" + data));
        }
    }

    static String digest(String value) {
        try {
            byte[] bytes = MessageDigest.getInstance("SHA-256")
                    .digest(value.getBytes(StandardCharsets.UTF_8));
            return HexFormat.of().formatHex(bytes);
        } catch (Exception exception) {
            throw new IllegalStateException("SHA-256 unavailable.", exception);
        }
    }

    static final class Node {
        final String id;
        final List<Block> chain = new ArrayList<>();
        final Set<String> peers = new TreeSet<>();

        Node(String id, Block genesis) {
            if (id == null || id.isBlank() || genesis.height() != 0)
                throw new IllegalArgumentException("Invalid node or genesis block.");
            this.id = id;
            chain.add(genesis);
        }

        Block tip() { return chain.get(chain.size() - 1); }

        boolean accept(Block candidate) {
            Block current = tip();
            if (candidate.height() != current.height() + 1) return false;
            if (!candidate.previousHash().equals(current.hash())) return false;
            String expected = digest(candidate.height() + "|" +
                    candidate.previousHash() + "|" + candidate.data());
            if (!expected.equals(candidate.hash())) return false;
            chain.add(candidate);
            return true;
        }

        boolean valid() {
            for (int i = 0; i < chain.size(); i++) {
                Block block = chain.get(i);
                if (!digest(block.height() + "|" + block.previousHash() + "|" +
                        block.data()).equals(block.hash())) return false;
                if (i == 0) {
                    if (block.height() != 0 || !block.previousHash().equals("0".repeat(64)))
                        return false;
                } else {
                    Block parent = chain.get(i - 1);
                    if (block.height() != parent.height() + 1 ||
                            !block.previousHash().equals(parent.hash())) return false;
                }
            }
            return !chain.isEmpty();
        }
    }

    static final class Network {
        final Map<String, Node> nodes = new TreeMap<>();

        void register(Node node) {
            if (nodes.putIfAbsent(node.id, node) != null)
                throw new IllegalArgumentException("Duplicate node identifier.");
        }

        void connect(String firstId, String secondId) {
            if (firstId.equals(secondId))
                throw new IllegalArgumentException("Self-peering is not allowed.");
            Node first = nodes.get(firstId), second = nodes.get(secondId);
            if (first == null || second == null)
                throw new IllegalArgumentException("Both peers must be registered.");
            first.peers.add(secondId);
            second.peers.add(firstId);
        }

        Map<String, Boolean> relay(String senderId, Block block) {
            Node sender = nodes.get(senderId);
            if (sender == null) throw new IllegalArgumentException("Unknown sender.");
            Map<String, Boolean> results = new TreeMap<>();
            for (String peerId : sender.peers)
                results.put(peerId, nodes.get(peerId).accept(block));
            return results;
        }
    }

    public static void main(String[] args) {
        String zero = "0".repeat(64);
        Block genesis = Block.create(0, zero, "genesis");
        Network network = new Network();
        for (String id : List.of("node-A", "node-B", "node-C"))
            network.register(new Node(id, genesis));

        network.connect("node-A", "node-B");
        network.connect("node-A", "node-C");
        Block next = Block.create(1, genesis.hash(), "transaction batch 001");

        Node sender = network.nodes.get("node-A");
        boolean accepted = sender.accept(next);
        Map<String, Boolean> peers = accepted
                ? network.relay("node-A", next) : Map.of();

        System.out.println("sender_accepted=" + accepted);
        System.out.println("peer_results=" + peers);
        network.nodes.forEach((id, node) ->
                System.out.println(id + "_height=" + node.tip().height()));
        System.out.println("all_chains_valid=" +
                network.nodes.values().stream().allMatch(Node::valid));
    }
}
