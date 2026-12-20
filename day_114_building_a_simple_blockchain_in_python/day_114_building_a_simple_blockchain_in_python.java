// Day 114: simple hash-linked chain and toy proof-of-work.
// Java 17: javac day_114_building_a_simple_blockchain_in_python.java

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.*;

public class day_114_building_a_simple_blockchain_in_python {
    static String sha256(String value) {
        try { return HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256")
                .digest(value.getBytes(StandardCharsets.UTF_8))); }
        catch (Exception e) { throw new IllegalStateException(e); }
    }
    static final class Block {
        final int index;
        final long timestamp;
        final List<String> transactions;
        final String previousHash;
        long nonce;
        String hash;
        Block(int index, List<String> txs, String previousHash) {
            if (index < 0 || txs == null || txs.isEmpty() ||
                    txs.stream().anyMatch(Objects::isNull))
                throw new IllegalArgumentException("Invalid block.");
            this.index = index; this.timestamp = System.currentTimeMillis() / 1000;
            this.transactions = new ArrayList<>(txs); this.previousHash = previousHash;
        }
        String calculate() {
            return sha256(index + "|" + timestamp + "|" + transactions +
                    "|" + previousHash + "|" + nonce);
        }
        void mine(int difficulty) {
            if (difficulty < 0 || difficulty > 4) throw new IllegalArgumentException("Difficulty.");
            do { hash = calculate(); nonce++; }
            while (!hash.startsWith("0".repeat(difficulty)));
            nonce--;
        }
    }
    static final class Blockchain {
        final int difficulty;
        final List<Block> chain = new ArrayList<>();
        Blockchain(int difficulty) {
            this.difficulty = difficulty;
            Block genesis = new Block(0, List.of("genesis"), "0".repeat(64));
            genesis.mine(0); chain.add(genesis);
        }
        void add(List<String> transactions) {
            Block parent = chain.get(chain.size() - 1);
            Block block = new Block(chain.size(), transactions, parent.hash);
            block.mine(difficulty); chain.add(block);
        }
        boolean valid() {
            for (int i = 0; i < chain.size(); i++) {
                Block block = chain.get(i);
                if (block.index != i || !block.calculate().equals(block.hash)) return false;
                if (i == 0) {
                    if (!block.previousHash.equals("0".repeat(64))) return false;
                } else if (!block.previousHash.equals(chain.get(i - 1).hash) ||
                        !block.hash.startsWith("0".repeat(difficulty))) return false;
            }
            return true;
        }
    }
    public static void main(String[] args) {
        Blockchain chain = new Blockchain(2);
        chain.add(List.of("Alice pays Bob 10 units", "Carol pays Dan 4 units"));
        chain.add(List.of("Bob pays Erin 3 units"));
        System.out.println("chain_valid=" + chain.valid());
        chain.chain.get(1).transactions.set(0, "tampered transaction");
        System.out.println("tampering_detected=" + !chain.valid());
    }
}
