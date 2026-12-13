/*
 * Blockchain Transaction Ledger
 * Java 17 implementation using MessageDigest SHA-256.
 *
 * Compile:
 * javac BlockchainLedger.java
 *
 * Run:
 * java BlockchainLedger
 *
 * Input:
 * sender,recipient,amount_minor,timestamp_epoch
 */

import java.io.BufferedReader;
import java.io.InputStreamReader;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.ArrayList;
import java.util.Collections;
import java.util.HexFormat;
import java.util.List;
import java.util.Map;
import java.util.TreeMap;
import java.util.regex.Pattern;

public class BlockchainLedger {

    private static final String GENESIS_HASH = "0".repeat(64);

    private static final Pattern ACCOUNT_PATTERN =
            Pattern.compile("^[a-zA-Z][a-zA-Z0-9_]{0,31}$");

    private final Map<String, Long> initialBalances;
    private final Map<String, Long> balances;
    private final List<Transaction> transactions;

    private String lastHash;
    private long lastTimestamp;

    public record Transaction(
            long transactionId,
            String sender,
            String recipient,
            long amountMinor,
            long timestamp,
            String previousHash,
            String transactionHash
    ) {}

    public BlockchainLedger(Map<String, Long> accounts) {
        if (accounts == null || accounts.isEmpty()) {
            throw new IllegalArgumentException(
                    "At least one account is required."
            );
        }

        this.initialBalances = new TreeMap<>();
        this.balances = new TreeMap<>();
        this.transactions = new ArrayList<>();

        for (Map.Entry<String, Long> entry : accounts.entrySet()) {
            String account = entry.getKey();
            Long balance = entry.getValue();

            if (account == null ||
                    !ACCOUNT_PATTERN.matcher(account).matches()) {
                throw new IllegalArgumentException("Invalid account.");
            }

            if (balance == null || balance < 0) {
                throw new IllegalArgumentException(
                        "Invalid initial balance."
                );
            }

            initialBalances.put(account, balance);
            balances.put(account, balance);
        }

        lastHash = GENESIS_HASH;
        lastTimestamp = 0;
    }

    private static String calculateHash(
            long id,
            String sender,
            String recipient,
            long amount,
            long timestamp,
            String previousHash
    ) {
        try {
            String payload = id + "|" +
                    sender + "|" +
                    recipient + "|" +
                    amount + "|" +
                    timestamp + "|" +
                    previousHash;

            MessageDigest digest = MessageDigest.getInstance("SHA-256");

            byte[] hash = digest.digest(
                    payload.getBytes(StandardCharsets.UTF_8)
            );

            return HexFormat.of().formatHex(hash);

        } catch (Exception e) {
            throw new IllegalStateException(
                    "SHA-256 calculation failed.", e
            );
        }
    }

    public synchronized Transaction transfer(
            String sender,
            String recipient,
            long amount,
            long timestamp
    ) {
        if (sender == null ||
                !ACCOUNT_PATTERN.matcher(sender).matches()) {
            throw new IllegalArgumentException("Invalid sender.");
        }

        if (recipient == null ||
                !ACCOUNT_PATTERN.matcher(recipient).matches()) {
            throw new IllegalArgumentException("Invalid recipient.");
        }

        if (!balances.containsKey(sender) ||
                !balances.containsKey(recipient)) {
            throw new IllegalArgumentException("Unknown account.");
        }

        if (sender.equals(recipient)) {
            throw new IllegalArgumentException(
                    "Self-transfers are not permitted."
            );
        }

        if (amount <= 0) {
            throw new IllegalArgumentException(
                    "Amount must be positive."
            );
        }

        if (timestamp <= 0 || timestamp < lastTimestamp) {
            throw new IllegalArgumentException(
                    "Invalid or out-of-order timestamp."
            );
        }

        if (balances.get(sender) < amount) {
            throw new IllegalArgumentException("Insufficient funds.");
        }

        if (balances.get(recipient) > Long.MAX_VALUE - amount) {
            throw new ArithmeticException("Recipient balance overflow.");
        }

        long id = transactions.size() + 1L;
        String previousHash = lastHash;

        String transactionHash = calculateHash(
                id,
                sender,
                recipient,
                amount,
                timestamp,
                previousHash
        );

        Transaction tx = new Transaction(
                id,
                sender,
                recipient,
                amount,
                timestamp,
                previousHash,
                transactionHash
        );

        // Commit after all validation and hash calculation.
        balances.put(sender, balances.get(sender) - amount);
        balances.put(recipient, balances.get(recipient) + amount);

        transactions.add(tx);

        lastHash = transactionHash;
        lastTimestamp = timestamp;

        return tx;
    }

    public synchronized boolean verifyChain() {
        Map<String, Long> reconstructed =
                new TreeMap<>(initialBalances);

        String previousHash = GENESIS_HASH;
        long previousTimestamp = 0;

        for (int i = 0; i < transactions.size(); i++) {
            Transaction tx = transactions.get(i);

            if (tx.transactionId() != i + 1L) {
                return false;
            }

            if (!tx.previousHash().equals(previousHash)) {
                return false;
            }

            if (!reconstructed.containsKey(tx.sender()) ||
                    !reconstructed.containsKey(tx.recipient())) {
                return false;
            }

            if (tx.sender().equals(tx.recipient()) ||
                    tx.amountMinor() <= 0) {
                return false;
            }

            if (tx.timestamp() <= 0 ||
                    tx.timestamp() < previousTimestamp) {
                return false;
            }

            if (reconstructed.get(tx.sender()) < tx.amountMinor()) {
                return false;
            }

            if (reconstructed.get(tx.recipient()) >
                    Long.MAX_VALUE - tx.amountMinor()) {
                return false;
            }

            String expectedHash = calculateHash(
                    tx.transactionId(),
                    tx.sender(),
                    tx.recipient(),
                    tx.amountMinor(),
                    tx.timestamp(),
                    tx.previousHash()
            );

            if (!expectedHash.equals(tx.transactionHash())) {
                return false;
            }

            reconstructed.put(
                    tx.sender(),
                    reconstructed.get(tx.sender()) - tx.amountMinor()
            );

            reconstructed.put(
                    tx.recipient(),
                    reconstructed.get(tx.recipient()) + tx.amountMinor()
            );

            previousHash = tx.transactionHash();
            previousTimestamp = tx.timestamp();
        }

        return reconstructed.equals(balances) &&
                previousHash.equals(lastHash);
    }

    public synchronized void printLedger() {
        System.out.println("\nBLOCKCHAIN LEDGER");

        for (Transaction tx : transactions) {
            System.out.println(
                    "Transaction #" + tx.transactionId() +
                    " | Sender: " + tx.sender() +
                    " | Recipient: " + tx.recipient() +
                    " | Amount: " + tx.amountMinor() +
                    " | Timestamp: " + tx.timestamp() +
                    " | Previous Hash: " + tx.previousHash() +
                    " | Hash: " + tx.transactionHash()
            );
        }

        System.out.println("\nBALANCES");

        balances.forEach(
                (account, balance) ->
                        System.out.println(account + ": " + balance)
        );

        System.out.println("TRANSACTIONS: " + transactions.size());
        System.out.println("CHAIN VALID: " + verifyChain());
    }

    public static void main(String[] args) {
        try {
            Map<String, Long> accounts = new TreeMap<>();

            accounts.put("alice", 100000L);
            accounts.put("bob", 50000L);
            accounts.put("carol", 0L);

            BlockchainLedger ledger = new BlockchainLedger(accounts);

            List<String> lines = new ArrayList<>();

            try (BufferedReader reader = new BufferedReader(
                    new InputStreamReader(
                            System.in,
                            StandardCharsets.UTF_8
                    )
            )) {
                String line;

                while ((line = reader.readLine()) != null) {
                    if (!line.isBlank()) {
                        lines.add(line.trim());
                    }
                }
            }

            if (lines.isEmpty()) {
                lines.add("alice,bob,10000,1765500000");
                lines.add("bob,carol,2500,1765500100");
            }

            for (int i = 0; i < lines.size(); i++) {
                try {
                    String[] fields = lines.get(i).split(",", -1);

                    if (fields.length != 4) {
                        throw new IllegalArgumentException(
                                "Expected four comma-separated fields."
                        );
                    }

                    String sender = fields[0].trim();
                    String recipient = fields[1].trim();

                    long amount = Long.parseLong(fields[2].trim());
                    long timestamp = Long.parseLong(fields[3].trim());

                    Transaction tx = ledger.transfer(
                            sender,
                            recipient,
                            amount,
                            timestamp
                    );

                    System.out.println(
                            "ACCEPTED: Transaction #" +
                            tx.transactionId() +
                            " Hash=" + tx.transactionHash()
                    );

                } catch (IllegalArgumentException |
                         ArithmeticException e) {
                    System.err.println(
                            "REJECTED: Line " + (i + 1) +
                            ": " + e.getMessage()
                    );
                }
            }

            ledger.printLedger();

            if (!ledger.verifyChain()) {
                System.err.println(
                        "SECURITY ERROR: Chain verification failed."
                );
                System.exit(1);
            }

        } catch (Exception e) {
            System.err.println("FATAL ERROR: " + e.getMessage());
            System.exit(1);
        }
    }
}
