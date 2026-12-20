// Day 112: structural block validation with toy leading-zero work.
// Java 17: javac day_112_block_validation.java && java day_112_block_validation

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.*;

public class day_112_block_validation {
    static String hash(String value) {
        try {
            return HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256")
                    .digest(value.getBytes(StandardCharsets.UTF_8)));
        } catch (Exception e) { throw new IllegalStateException(e); }
    }
    static String merkleRoot(List<String> transactions) {
        if (transactions.isEmpty()) return hash("EMPTY");
        List<String> level = new ArrayList<>();
        for (String tx : transactions) level.add(hash("LEAF|" + tx));
        while (level.size() > 1) {
            if (level.size() % 2 == 1) level.add(level.get(level.size() - 1));
            List<String> next = new ArrayList<>();
            for (int i = 0; i < level.size(); i += 2)
                next.add(hash("NODE|" + level.get(i) + level.get(i + 1)));
            level = next;
        }
        return level.get(0);
    }
    record Block(int height, String previous, long timestamp,
                 List<String> transactions, String root, long nonce, String hash) {}
    static String headerHash(Block b) {
        return hash(b.height() + "|" + b.previous() + "|" + b.timestamp()
                + "|" + b.root() + "|" + b.nonce());
    }
    static boolean validate(Block parent, Block b, int difficulty) {
        if (b.height() != parent.height() + 1 ||
                !b.previous().equals(parent.hash()) ||
                b.timestamp() <= parent.timestamp() ||
                b.timestamp() > System.currentTimeMillis() / 1000 + 7200 ||
                b.transactions().isEmpty() || b.transactions().size() > 100 ||
                !b.root().equals(merkleRoot(b.transactions()))) return false;
        String expected = headerHash(b);
        return expected.equals(b.hash()) && expected.startsWith("0".repeat(difficulty));
    }
    public static void main(String[] args) {
        long now = System.currentTimeMillis() / 1000;
        Block genesis = new Block(0, "0".repeat(64), now - 10,
                List.of("genesis"), merkleRoot(List.of("genesis")), 0, "trusted-genesis");
        List<String> txs = List.of("tx-001", "tx-002");
        String root = merkleRoot(txs);
        long nonce = 0;
        Block candidate;
        do {
            candidate = new Block(1, genesis.hash(), now, txs, root, nonce,
                    "pending");
            candidate = new Block(1, genesis.hash(), now, txs, root, nonce,
                    headerHash(candidate));
            nonce++;
        } while (!candidate.hash().startsWith("0"));
        System.out.println("valid_block=" + validate(genesis, candidate, 1));
        Block altered = new Block(candidate.height(), candidate.previous(),
                candidate.timestamp(), List.of("tx-001", "tampered"),
                candidate.root(), candidate.nonce(), candidate.hash());
        System.out.println("tampered_body_rejected=" + !validate(genesis, altered, 1));
    }
}
