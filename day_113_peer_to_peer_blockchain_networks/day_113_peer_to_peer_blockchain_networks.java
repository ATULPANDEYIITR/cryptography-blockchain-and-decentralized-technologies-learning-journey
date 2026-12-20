// Day 113: P2P gossip simulation with bounded hops and duplicate suppression.
// Java 17: javac day_113_peer_to_peer_blockchain_networks.java

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.*;

public class day_113_peer_to_peer_blockchain_networks {
    record Message(String id, String payload, int ttl) {}
    record Envelope(String node, Message message, String previousPeer) {}

    static String hash(String value) {
        try { return HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256")
                .digest(value.getBytes(StandardCharsets.UTF_8))); }
        catch (Exception e) { throw new IllegalStateException(e); }
    }

    static final class Network {
        final Map<String, Set<String>> peers = new TreeMap<>();
        final Map<String, Set<String>> seen = new HashMap<>();

        void addNode(String id) {
            if (id == null || id.isBlank() || peers.containsKey(id))
                throw new IllegalArgumentException("Node ID must be unique.");
            peers.put(id, new TreeSet<>());
            seen.put(id, new HashSet<>());
        }
        void connect(String a, String b) {
            if (a.equals(b) || !peers.containsKey(a) || !peers.containsKey(b))
                throw new IllegalArgumentException("Invalid peer connection.");
            peers.get(a).add(b); peers.get(b).add(a);
        }
        Set<String> gossip(String origin, Message message) {
            if (!peers.containsKey(origin)) throw new IllegalArgumentException("Unknown origin.");
            Queue<Envelope> queue = new ArrayDeque<>();
            queue.add(new Envelope(origin, message, null));
            Set<String> received = new TreeSet<>();
            while (!queue.isEmpty()) {
                Envelope item = queue.remove();
                if (item.message().ttl() < 0 ||
                        !seen.get(item.node()).add(item.message().id())) continue;
                received.add(item.node());
                if (item.message().ttl() == 0) continue;
                for (String peer : peers.get(item.node())) {
                    if (!peer.equals(item.previousPeer())) {
                        Message forwarded = new Message(item.message().id(),
                                item.message().payload(), item.message().ttl() - 1);
                        queue.add(new Envelope(peer, forwarded, item.node()));
                    }
                }
            }
            return received;
        }
    }

    public static void main(String[] args) {
        Network network = new Network();
        for (String id : List.of("A", "B", "C", "D", "E")) network.addNode(id);
        for (String[] edge : List.of(new String[]{"A","B"}, new String[]{"A","C"},
                new String[]{"B","D"}, new String[]{"C","D"}, new String[]{"D","E"}))
            network.connect(edge[0], edge[1]);
        Message message = new Message(hash("A|new-block:height-42"),
                "new-block:height-42", 3);
        System.out.println("first_delivery=" + network.gossip("A", message));
        System.out.println("duplicate_delivery=" + network.gossip("A", message));
    }
}
