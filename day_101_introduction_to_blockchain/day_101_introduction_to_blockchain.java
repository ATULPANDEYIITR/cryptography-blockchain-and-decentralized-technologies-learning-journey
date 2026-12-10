import java.math.BigDecimal;
import java.math.RoundingMode;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.ArrayList;
import java.util.Collections;
import java.util.HashMap;
import java.util.HashSet;
import java.util.HexFormat;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.TreeMap;
import java.util.concurrent.atomic.AtomicLong;

/*
 * Introduction to Blockchain
 *
 * Enterprise-oriented blockchain model.
 *
 * Features:
 * - Immutable transaction records
 * - SHA-256 hashing
 * - Merkle trees
 * - Proof-of-Work
 * - Mining rewards
 * - Transaction validation
 * - Ledger accounting
 * - Chain integrity verification
 * - Duplicate prevention
 * - Explicit state transitions
 * - Enterprise validation services
 *
 * Java 17
 */

public class BlockchainEnterprise {

    private static final int DIFFICULTY = 3;

    private static final BigDecimal MINING_REWARD =
            new BigDecimal("10.00000000");

    private static final BigDecimal MAX_AMOUNT =
            new BigDecimal("1000000000.00000000");

    private static final int MAX_TRANSACTIONS = 1000;

    private static final AtomicLong NONCE_SEQUENCE =
            new AtomicLong(1);

    enum TransactionStatus {
        PENDING,
        CONFIRMED,
        REJECTED
    }

    enum BlockStatus {
        CREATED,
        MINING,
        MINED,
        VALIDATED
    }

    enum NetworkStatus {
        ACTIVE,
        DEGRADED,
        HALTED
    }

    record Transaction(
            String sender,
            String recipient,
            BigDecimal amount,
            long timestamp,
            long nonce,
            String id
    ) {
        Transaction {
            sender = validateAccount(sender);
            recipient = validateAccount(recipient);

            amount = validateAmount(amount);

            if (sender.equals(recipient)) {
                throw new IllegalArgumentException(
                        "Self-transfers are prohibited"
                );
            }

            if (timestamp <= 0) {
                throw new IllegalArgumentException(
                        "Invalid transaction timestamp"
                );
            }

            if (nonce <= 0) {
                throw new IllegalArgumentException(
                        "Invalid transaction nonce"
                );
            }

            String calculated = calculateId(
                    sender,
                    recipient,
                    amount,
                    timestamp,
                    nonce
            );

            if (id == null || id.isBlank()) {
                id = calculated;
            } else if (!id.equals(calculated)) {
                throw new IllegalArgumentException(
                        "Transaction ID integrity failure"
                );
            }
        }

        static Transaction create(
                String sender,
                String recipient,
                BigDecimal amount
        ) {
            long nonce = NONCE_SEQUENCE.getAndIncrement();

            return new Transaction(
                    sender,
                    recipient,
                    amount,
                    System.currentTimeMillis(),
                    nonce,
                    null
            );
        }

        private static String calculateId(
                String sender,
                String recipient,
                BigDecimal amount,
                long timestamp,
                long nonce
        ) {
            String data = String.join(
                    "|",
                    sender,
                    recipient,
                    amount.toPlainString(),
                    Long.toString(timestamp),
                    Long.toString(nonce)
            );

            return Hashing.sha256(data);
        }
    }

    record BlockHeader(
            long index,
            long timestamp,
            String previousHash,
            String merkleRoot,
            int difficulty,
            long nonce
    ) {
        BlockHeader {
            if (index < 0 || timestamp <= 0) {
                throw new IllegalArgumentException(
                        "Invalid block header"
                );
            }

            if (previousHash == null || previousHash.length() != 64) {
                throw new IllegalArgumentException(
                        "Invalid previous hash"
                );
            }

            if (merkleRoot == null || merkleRoot.length() != 64) {
                throw new IllegalArgumentException(
                        "Invalid Merkle root"
                );
            }

            if (difficulty < 1 || difficulty > 6 || nonce < 0) {
                throw new IllegalArgumentException(
                        "Invalid mining parameters"
                );
            }
        }

        String serialize() {
            return String.join(
                    "|",
                    Long.toString(index),
                    Long.toString(timestamp),
                    previousHash,
                    merkleRoot,
                    Integer.toString(difficulty),
                    Long.toString(nonce)
            );
        }
    }

    static final class Hashing {

        private Hashing() {}

        static String sha256(String input) {
            try {
                MessageDigest digest =
                        MessageDigest.getInstance("SHA-256");

                byte[] hash = digest.digest(
                        input.getBytes(StandardCharsets.UTF_8)
                );

                return HexFormat.of().formatHex(hash);

            } catch (NoSuchAlgorithmException exception) {
                throw new IllegalStateException(
                        "SHA-256 is unavailable",
                        exception
                );
            }
        }

        static String merkleRoot(List<Transaction> transactions) {
            if (transactions.isEmpty()) {
                return sha256("EMPTY_MERKLE_TREE");
            }

            List<String> level = new ArrayList<>();

            for (Transaction transaction : transactions) {
                level.add(transaction.id());
            }

            while (level.size() > 1) {
                if (level.size() % 2 != 0) {
                    level.add(level.get(level.size() - 1));
                }

                List<String> next = new ArrayList<>();

                for (int i = 0; i < level.size(); i += 2) {
                    next.add(
                            sha256(level.get(i) + level.get(i + 1))
                    );
                }

                level = next;
            }

            return level.get(0);
        }
    }

    static final class Block {

        private final List<Transaction> transactions;

        private BlockHeader header;

        private String hash;

        private BlockStatus status;

        Block(
                long index,
                String previousHash,
                List<Transaction> transactions,
                int difficulty
        ) {
            if (transactions == null ||
                    transactions.size() > MAX_TRANSACTIONS + 1) {
                throw new IllegalArgumentException(
                        "Invalid block transaction count"
                );
            }

            this.transactions = List.copyOf(transactions);

            this.header = new BlockHeader(
                    index,
                    System.currentTimeMillis(),
                    previousHash,
                    Hashing.merkleRoot(this.transactions),
                    difficulty,
                    0
            );

            this.status = BlockStatus.CREATED;
        }

        synchronized long mine() {
            if (status != BlockStatus.CREATED) {
                throw new IllegalStateException(
                        "Block cannot enter mining from current state"
                );
            }

            status = BlockStatus.MINING;

            long iterations = 0;

            String target = "0".repeat(header.difficulty());

            try {
                while (true) {
                    String candidate = Hashing.sha256(
                            header.serialize()
                    );

                    iterations++;

                    if (candidate.startsWith(target)) {
                        hash = candidate;
                        status = BlockStatus.MINED;
                        return iterations;
                    }

                    header = new BlockHeader(
                            header.index(),
                            header.timestamp(),
                            header.previousHash(),
                            header.merkleRoot(),
                            header.difficulty(),
                            header.nonce() + 1
                    );

                    if (header.nonce() > 100_000_000L) {
                        throw new IllegalStateException(
                                "Mining limit exceeded"
                        );
                    }
                }

            } catch (RuntimeException exception) {
                status = BlockStatus.CREATED;
                throw exception;
            }
        }

        synchronized boolean validate() {
            if (hash == null) {
                return false;
            }

            if (!Hashing.merkleRoot(transactions).equals(
                    header.merkleRoot()
            )) {
                return false;
            }

            if (!hash.equals(Hashing.sha256(header.serialize()))) {
                return false;
            }

            if (!hash.startsWith(
                    "0".repeat(header.difficulty())
            )) {
                return false;
            }

            status = BlockStatus.VALIDATED;

            return true;
        }

        long index() {
            return header.index();
        }

        long timestamp() {
            return header.timestamp();
        }

        String hash() {
            return hash;
        }

        String previousHash() {
            return header.previousHash();
        }

        String merkleRoot() {
            return header.merkleRoot();
        }

        List<Transaction> transactions() {
            return transactions;
        }

        BlockStatus status() {
            return status;
        }

        void printDetails() {
            System.out.println("\nBlock " + index());
            System.out.println("Hash: " + hash);
            System.out.println("Previous hash: " + previousHash());
            System.out.println("Merkle root: " + merkleRoot());
            System.out.println("Transactions: " + transactions.size());
            System.out.println("Status: " + status);
        }
    }

    static final class TransactionService {

        private final Set<String> knownIds = new HashSet<>();

        private final List<Transaction> pending = new ArrayList<>();

        synchronized void submit(Transaction transaction) {
            if (transaction == null) {
                throw new IllegalArgumentException(
                        "Transaction is required"
                );
            }

            if (knownIds.contains(transaction.id())) {
                throw new IllegalArgumentException(
                        "Duplicate transaction"
                );
            }

            if (pending.size() >= MAX_TRANSACTIONS) {
                throw new IllegalStateException(
                        "Pending transaction capacity exceeded"
                );
            }

            pending.add(transaction);
            knownIds.add(transaction.id());
        }

        synchronized List<Transaction> snapshot() {
            return List.copyOf(pending);
        }

        synchronized void confirm(List<Transaction> confirmed) {
            Set<String> ids = new HashSet<>();

            for (Transaction transaction : confirmed) {
                ids.add(transaction.id());
            }

            pending.removeIf(tx -> ids.contains(tx.id()));
        }

        synchronized void registerConfirmed(String id) {
            knownIds.add(id);
        }

        synchronized int pendingCount() {
            return pending.size();
        }
    }

    static final class LedgerService {

        private final List<Block> chain = new ArrayList<>();

        private final TransactionService transactionService;

        private final Set<String> confirmedIds = new HashSet<>();

        private NetworkStatus networkStatus = NetworkStatus.ACTIVE;

        LedgerService(TransactionService transactionService) {
            this.transactionService = transactionService;

            Block genesis = new Block(
                    0,
                    "0".repeat(64),
                    List.of(),
                    DIFFICULTY
            );

            genesis.mine();

            chain.add(genesis);
        }

        synchronized Block latestBlock() {
            return chain.get(chain.size() - 1);
        }

        synchronized Block minePendingTransactions(
                String minerAddress
        ) {
            if (networkStatus != NetworkStatus.ACTIVE) {
                throw new IllegalStateException(
                        "Network is not active"
                );
            }

            minerAddress = validateAccount(minerAddress);

            List<Transaction> snapshot =
                    transactionService.snapshot();

            if (snapshot.isEmpty()) {
                throw new IllegalStateException(
                        "No transactions to mine"
                );
            }

            List<Transaction> blockTransactions =
                    new ArrayList<>(snapshot);

            Transaction reward = Transaction.create(
                    "NETWORK",
                    minerAddress,
                    MINING_REWARD
            );

            blockTransactions.add(reward);

            Block block = new Block(
                    chain.size(),
                    latestBlock().hash(),
                    blockTransactions,
                    DIFFICULTY
            );

            block.mine();

            if (!block.validate()) {
                networkStatus = NetworkStatus.HALTED;

                throw new IllegalStateException(
                        "Block integrity verification failed"
                );
            }

            // The chain and mempool update under one synchronized operation.
            if (!block.previousHash().equals(latestBlock().hash())) {
                throw new IllegalStateException(
                        "Chain changed during mining"
                );
            }

            chain.add(block);

            for (Transaction transaction : snapshot) {
                confirmedIds.add(transaction.id());
            }

            confirmedIds.add(reward.id());

            transactionService.confirm(snapshot);

            return block;
        }

        synchronized boolean validateChain() {
            if (chain.isEmpty()) {
                return false;
            }

            if (
                    chain.get(0).index() != 0 ||
                    !chain.get(0).previousHash().equals("0".repeat(64)) ||
                    !chain.get(0).validate()
            ) {
                return false;
            }

            Set<String> transactionIds = new HashSet<>();

            for (int i = 1; i < chain.size(); i++) {
                Block current = chain.get(i);
                Block previous = chain.get(i - 1);

                if (current.index() != i) {
                    return false;
                }

                if (!current.previousHash().equals(previous.hash())) {
                    return false;
                }

                if (current.timestamp() < previous.timestamp()) {
                    return false;
                }

                if (!current.validate()) {
                    return false;
                }

                for (Transaction transaction : current.transactions()) {
                    if (!transactionIds.add(transaction.id())) {
                        return false;
                    }
                }
            }

            return true;
        }

        synchronized BigDecimal getBalance(String account) {
            validateAccount(account);

            BigDecimal balance = BigDecimal.ZERO.setScale(8);

            for (Block block : chain) {
                for (Transaction transaction : block.transactions()) {
                    if (transaction.sender().equals(account)) {
                        balance = balance.subtract(transaction.amount());
                    }

                    if (transaction.recipient().equals(account)) {
                        balance = balance.add(transaction.amount());
                    }
                }
            }

            return balance;
        }

        synchronized Map<String, Object> statistics() {
            long transactions = chain.stream()
                    .mapToLong(block -> block.transactions().size())
                    .sum();

            Map<String, Object> result = new TreeMap<>();

            result.put("blocks", chain.size());
            result.put("confirmedTransactions", transactions);
            result.put(
                    "pendingTransactions",
                    transactionService.pendingCount()
            );
            result.put("networkStatus", networkStatus);
            result.put("valid", validateChain());

            return Collections.unmodifiableMap(result);
        }

        synchronized List<Block> getChain() {
            return List.copyOf(chain);
        }
    }

    static String validateAccount(String account) {
        if (account == null || account.isBlank()) {
            throw new IllegalArgumentException(
                    "Account identifier is required"
            );
        }

        String normalized = account.trim();

        if (!normalized.matches("[A-Za-z0-9_.-]{1,128}")) {
            throw new IllegalArgumentException(
                    "Invalid account identifier"
            );
        }

        return normalized;
    }

    static BigDecimal validateAmount(BigDecimal amount) {
        if (amount == null) {
            throw new IllegalArgumentException(
                    "Amount is required"
            );
        }

        BigDecimal normalized = amount.setScale(
                8,
                RoundingMode.UNNECESSARY
        );

        if (
                normalized.signum() <= 0 ||
                normalized.compareTo(MAX_AMOUNT) > 0
        ) {
            throw new IllegalArgumentException(
                    "Amount outside permitted range"
            );
        }

        return normalized;
    }

    public static void main(String[] args) {
        try {
            System.out.println("=== ENTERPRISE BLOCKCHAIN ===");

            TransactionService transactionService =
                    new TransactionService();

            LedgerService ledger =
                    new LedgerService(transactionService);

            List<Transaction> transactions = List.of(
                    Transaction.create(
                            "Alice",
                            "Bob",
                            new BigDecimal("25.50000000")
                    ),
                    Transaction.create(
                            "Bob",
                            "Charlie",
                            new BigDecimal("5.25000000")
                    ),
                    Transaction.create(
                            "Charlie",
                            "David",
                            new BigDecimal("2.00000000")
                    )
            );

            for (Transaction transaction : transactions) {
                transactionService.submit(transaction);
            }

            Block mined = ledger.minePendingTransactions("Miner01");

            mined.printDetails();

            System.out.println("\nAccount balances:");

            for (String account : List.of(
                    "Alice",
                    "Bob",
                    "Charlie",
                    "David",
                    "Miner01"
            )) {
                System.out.println(
                        account + ": " + ledger.getBalance(account)
                );
            }

            System.out.println("\nChain validation:");
            System.out.println(ledger.validateChain());

            System.out.println("\nNetwork statistics:");
            ledger.statistics().forEach(
                    (key, value) ->
                            System.out.println(key + ": " + value)
            );

            // Verify duplicate rejection.
            try {
                transactionService.submit(transactions.get(0));
            } catch (IllegalArgumentException exception) {
                System.out.println(
                        "\nDuplicate prevented: " + exception.getMessage()
                );
            }

            // Verify invalid amount rejection.
            try {
                Transaction.create(
                        "Alice",
                        "Bob",
                        new BigDecimal("-10")
                );
            } catch (IllegalArgumentException exception) {
                System.out.println(
                        "Invalid transaction prevented: "
                                + exception.getMessage()
                );
            }

            System.out.println("\nBlockchain execution completed.");

        } catch (RuntimeException exception) {
            System.err.println(
                    "Enterprise blockchain failure: "
                            + exception.getMessage()
            );

            System.exitCode = 1;
        }
    }
}
