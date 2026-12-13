import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.ArrayList;
import java.util.List;

/**
 * Blockchain Hash Demonstration
 * Java 17
 *
 * Features:
 * - SHA-256 hashing
 * - Merkle root calculation
 * - Block hash linking
 * - Integrity verification
 * - Tampering detection
 */
public class BlockchainHashDemo {

    private static final String GENESIS_HASH = "0".repeat(64);
    private static final int MAX_TRANSACTIONS = 1000;

    private static String sha256(byte[] data) {
        try {
            MessageDigest digest = MessageDigest.getInstance("SHA-256");
            byte[] result = digest.digest(data);

            StringBuilder hexadecimal = new StringBuilder();

            for (byte value : result) {
                hexadecimal.append(
                    String.format("%02x", value & 0xff)
                );
            }

            return hexadecimal.toString();

        } catch (NoSuchAlgorithmException exception) {
            throw new IllegalStateException(
                "SHA-256 is unavailable.",
                exception
            );
        }
    }

    private static String sha256(String data) {
        return sha256(data.getBytes(StandardCharsets.UTF_8));
    }

    private static byte[] hexToBytes(String hex) {
        if (hex.length() % 2 != 0) {
            throw new IllegalArgumentException(
                "Invalid hexadecimal input."
            );
        }

        byte[] bytes = new byte[hex.length() / 2];

        for (int i = 0; i < bytes.length; i++) {
            int high = Character.digit(hex.charAt(i * 2), 16);
            int low = Character.digit(hex.charAt(i * 2 + 1), 16);

            if (high < 0 || low < 0) {
                throw new IllegalArgumentException(
                    "Invalid hexadecimal character."
                );
            }

            bytes[i] = (byte) ((high << 4) | low);
        }

        return bytes;
    }

    private static String merkleRoot(List<String> transactions) {
        if (transactions.isEmpty()) {
            return sha256("");
        }

        List<String> level = new ArrayList<>();

        for (String transaction : transactions) {
            level.add(sha256(transaction));
        }

        while (level.size() > 1) {
            if (level.size() % 2 != 0) {
                level.add(level.get(level.size() - 1));
            }

            List<String> nextLevel = new ArrayList<>();

            for (int i = 0; i < level.size(); i += 2) {
                byte[] left = hexToBytes(level.get(i));
                byte[] right = hexToBytes(level.get(i + 1));

                byte[] combined = new byte[left.length + right.length];

                System.arraycopy(
                    left, 0, combined, 0, left.length
                );

                System.arraycopy(
                    right, 0, combined, left.length, right.length
                );

                nextLevel.add(sha256(combined));
            }

            level = nextLevel;
        }

        return level.get(0);
    }

    private static final class Block {
        private final int index;
        private final long timestamp;
        private final List<String> transactions;
        private final String previousHash;
        private String root;
        private final long nonce;

        Block(
            int index,
            List<String> transactions,
            String previousHash
        ) {
            this.index = index;
            this.timestamp = System.currentTimeMillis();
            this.transactions = new ArrayList<>(transactions);
            this.previousHash = previousHash;
            this.root = merkleRoot(this.transactions);
            this.nonce = 0;
        }

        String calculateHash() {
            StringBuilder payload = new StringBuilder();

            payload.append(index).append('|')
                .append(timestamp).append('|')
                .append(previousHash).append('|')
                .append(root).append('|')
                .append(nonce).append('|');

            for (String transaction : transactions) {
                payload.append(transaction.length())
                    .append(':')
                    .append(transaction);
            }

            return sha256(payload.toString());
        }
    }

    private static final class Blockchain {
        private final List<Block> chain = new ArrayList<>();
        private final List<String> hashes = new ArrayList<>();

        Blockchain() {
            Block genesis = new Block(
                0,
                List.of("Genesis Block"),
                GENESIS_HASH
            );

            chain.add(genesis);
            hashes.add(genesis.calculateHash());
        }

        void addBlock(List<String> transactions) {
            if (transactions == null || transactions.isEmpty()) {
                throw new IllegalArgumentException(
                    "Transactions cannot be empty."
                );
            }

            if (transactions.size() > MAX_TRANSACTIONS) {
                throw new IllegalArgumentException(
                    "Maximum transaction limit exceeded."
                );
            }

            for (String transaction : transactions) {
                if (
                    transaction == null ||
                    transaction.isBlank()
                ) {
                    throw new IllegalArgumentException(
                        "Invalid transaction."
                    );
                }
            }

            Block block = new Block(
                chain.size(),
                transactions,
                hashes.get(hashes.size() - 1)
            );

            chain.add(block);
            hashes.add(block.calculateHash());
        }

        String verifyChain() {
            if (chain.isEmpty()) {
                return "Blockchain is empty.";
            }

            for (int i = 0; i < chain.size(); i++) {
                Block block = chain.get(i);

                if (block.index != i) {
                    return "Invalid block index at " + i;
                }

                String expectedPrevious = i == 0
                    ? GENESIS_HASH
                    : hashes.get(i - 1);

                if (!block.previousHash.equals(expectedPrevious)) {
                    return "Broken chain link at block " + i;
                }

                if (!block.root.equals(merkleRoot(block.transactions))) {
                    return "Invalid Merkle root at block " + i;
                }

                if (!block.calculateHash().equals(hashes.get(i))) {
                    return "Block modified at index " + i;
                }
            }

            return "Blockchain integrity verified.";
        }

        void tamperWithBlock(int index, String transaction) {
            if (index < 0 || index >= chain.size()) {
                throw new IndexOutOfBoundsException(
                    "Invalid block index."
                );
            }

            if (transaction == null || transaction.isBlank()) {
                throw new IllegalArgumentException(
                    "Transaction cannot be empty."
                );
            }

            Block block = chain.get(index);
            block.transactions.set(0, transaction);
            block.root = merkleRoot(block.transactions);
        }

        void display() {
            for (int i = 0; i < chain.size(); i++) {
                Block block = chain.get(i);

                System.out.println("\nBlock: " + block.index);
                System.out.println("Timestamp: " + block.timestamp);
                System.out.println("Previous Hash: " + block.previousHash);
                System.out.println("Merkle Root: " + block.root);
                System.out.println("Hash: " + hashes.get(i));
                System.out.println("Transactions: " + block.transactions);
            }
        }
    }

    public static void main(String[] args) {
        try {
            Blockchain blockchain = new Blockchain();

            blockchain.addBlock(List.of(
                "Alice sends 10 coins to Bob",
                "Bob sends 3 coins to Charlie"
            ));

            blockchain.addBlock(List.of(
                "Charlie sends 2 coins to David",
                "David sends 1 coin to Eve"
            ));

            System.out.println("BLOCKCHAIN");
            blockchain.display();

            System.out.println("\nINITIAL VERIFICATION");
            System.out.println(blockchain.verifyChain());

            System.out.println("\nTAMPERING WITH BLOCK 1");

            blockchain.tamperWithBlock(
                1,
                "Alice sends 1000 coins to Mallory"
            );

            System.out.println("\nVERIFICATION AFTER TAMPERING");
            System.out.println(blockchain.verifyChain());

        } catch (IllegalArgumentException |
                 IndexOutOfBoundsException exception) {
            System.err.println("Error: " + exception.getMessage());
            System.exit(1);
        }
    }
}
