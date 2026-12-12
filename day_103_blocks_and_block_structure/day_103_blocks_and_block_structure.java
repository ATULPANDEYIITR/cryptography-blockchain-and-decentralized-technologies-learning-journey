import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.ArrayList;
import java.util.HexFormat;
import java.util.List;

class Block {

    private final int index;
    private final long timestamp;
    private String data;
    private final String previousHash;

    private long nonce;
    private String hash;

    public Block(
        int index,
        long timestamp,
        String data,
        String previousHash
    ) {
        if (index < 0) {
            throw new IllegalArgumentException("Invalid block index.");
        }

        if (data == null || data.isBlank()) {
            throw new IllegalArgumentException("Block data is required.");
        }

        if (previousHash == null || previousHash.isBlank()) {
            throw new IllegalArgumentException("Previous hash is required.");
        }

        this.index = index;
        this.timestamp = timestamp;
        this.data = data;
        this.previousHash = previousHash;
        this.nonce = 0;
        this.hash = "";
    }

    public String calculateHash() {
        String payload =
            index + "|" +
            timestamp + "|" +
            data.length() + ":" +
            data + "|" +
            previousHash + "|" +
            nonce;

        try {
            MessageDigest digest = MessageDigest.getInstance("SHA-256");

            byte[] result = digest.digest(
                payload.getBytes(StandardCharsets.UTF_8)
            );

            return HexFormat.of().formatHex(result);

        } catch (NoSuchAlgorithmException exception) {
            throw new IllegalStateException(
                "SHA-256 is unavailable.",
                exception
            );
        }
    }

    public void mine(int difficulty) {
        String target = "0".repeat(difficulty);

        while (true) {
            hash = calculateHash();

            if (hash.startsWith(target)) {
                return;
            }

            if (nonce == Long.MAX_VALUE) {
                throw new IllegalStateException("Nonce limit reached.");
            }

            nonce++;
        }
    }

    public int getIndex() {
        return index;
    }

    public long getTimestamp() {
        return timestamp;
    }

    public String getPreviousHash() {
        return previousHash;
    }

    public String getHash() {
        return hash;
    }

    public void tamper(String replacement) {
        if (replacement == null || replacement.isBlank()) {
            throw new IllegalArgumentException("Replacement data is required.");
        }

        this.data = replacement;
    }

    @Override
    public String toString() {
        return "\nBlock: " + index +
            "\nTimestamp: " + timestamp +
            "\nData: " + data +
            "\nPrevious Hash: " + previousHash +
            "\nNonce: " + nonce +
            "\nHash: " + hash + "\n";
    }
}

class Blockchain {

    private final int difficulty;
    private final List<Block> chain;

    public Blockchain(int difficulty) {
        if (difficulty < 1 || difficulty > 5) {
            throw new IllegalArgumentException(
                "Difficulty must be between 1 and 5."
            );
        }

        this.difficulty = difficulty;
        this.chain = new ArrayList<>();

        Block genesis = new Block(
            0,
            System.currentTimeMillis(),
            "Genesis Block",
            "0"
        );

        genesis.mine(difficulty);
        chain.add(genesis);
    }

    public void addBlock(String data) {
        Block previous = chain.get(chain.size() - 1);

        Block block = new Block(
            previous.getIndex() + 1,
            Math.max(System.currentTimeMillis(), previous.getTimestamp()),
            data,
            previous.getHash()
        );

        block.mine(difficulty);
        chain.add(block);
    }

    public boolean validate() {
        if (chain.isEmpty()) {
            return false;
        }

        String target = "0".repeat(difficulty);

        for (int i = 0; i < chain.size(); i++) {
            Block current = chain.get(i);

            if (current.getIndex() != i) {
                return false;
            }

            if (!current.getHash().equals(current.calculateHash())) {
                return false;
            }

            if (!current.getHash().startsWith(target)) {
                return false;
            }

            if (i == 0) {
                if (!current.getPreviousHash().equals("0")) {
                    return false;
                }
            } else {
                Block previous = chain.get(i - 1);

                if (!current.getPreviousHash().equals(previous.getHash())) {
                    return false;
                }

                if (current.getTimestamp() < previous.getTimestamp()) {
                    return false;
                }
            }
        }

        return true;
    }

    public void display() {
        for (Block block : chain) {
            System.out.println(block);
        }
    }

    public void tamperBlock(int index, String replacement) {
        if (index < 0 || index >= chain.size()) {
            throw new IndexOutOfBoundsException("Invalid block index.");
        }

        chain.get(index).tamper(replacement);
    }
}

public class Main {

    public static void main(String[] args) {
        try {
            Blockchain blockchain = new Blockchain(3);

            blockchain.addBlock("Alice -> Bob: 100");
            blockchain.addBlock("Bob -> Charlie: 40");
            blockchain.addBlock("Charlie -> David: 15");

            System.out.println("BLOCKCHAIN STRUCTURE");
            System.out.println("====================");

            blockchain.display();

            System.out.println("\nCHAIN VALIDATION");
            System.out.println("================");

            System.out.println("Valid: " + blockchain.validate());

            System.out.println("\nTAMPERING TEST");
            System.out.println("==============");

            blockchain.tamperBlock(1, "Alice -> Bob: 9999");

            System.out.println(
                "Valid after modification: " + blockchain.validate()
            );

        } catch (RuntimeException exception) {
            System.err.println("Execution error: " + exception.getMessage());
            System.exit(1);
        }
    }
}
