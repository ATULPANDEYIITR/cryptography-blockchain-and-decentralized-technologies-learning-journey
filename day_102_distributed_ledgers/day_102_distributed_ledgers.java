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
import java.util.Objects;
import java.util.Set;
import java.util.UUID;
import java.util.concurrent.atomic.AtomicLong;
import java.util.stream.Collectors;
import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;

/*
 * Enterprise Distributed Ledger Management System
 *
 * Java 17 implementation:
 * - Explicit domain records and enums.
 * - Permissioned participant registry.
 * - HMAC-authenticated transactions.
 * - SHA-256 block chaining.
 * - Proof-of-work.
 * - Immutable block records.
 * - Transaction state transitions.
 * - Independent ledger replicas.
 * - Consensus and synchronization services.
 * - Balance and nonce validation.
 *
 * Demonstration only. Production consensus requires a real
 * Byzantine fault-tolerant or crash-fault-tolerant protocol.
 */

public class DistributedLedger {

    enum TransactionStatus {
        PENDING,
        CONFIRMED,
        REJECTED
    }

    enum NodeStatus {
        ACTIVE,
        OFFLINE,
        QUARANTINED
    }

    static class LedgerException extends RuntimeException {
        LedgerException(String message) {
            super(message);
        }
    }

    static class AuthenticationException extends LedgerException {
        AuthenticationException(String message) {
            super(message);
        }
    }

    static class ConsensusException extends LedgerException {
        ConsensusException(String message) {
            super(message);
        }
    }

    record Transaction(
        String id,
        String sender,
        String receiver,
        long amount,
        long nonce,
        long timestamp,
        String signature
    ) {
        Transaction {
            Objects.requireNonNull(id);
            Objects.requireNonNull(sender);
            Objects.requireNonNull(receiver);
            Objects.requireNonNull(signature);

            if (
                id.isBlank() ||
                sender.isBlank() ||
                receiver.isBlank() ||
                sender.equals(receiver) ||
                amount <= 0 ||
                nonce < 0
            ) {
                throw new LedgerException("Invalid transaction fields");
            }
        }

        String payload() {
            return String.join(
                "|",
                id,
                sender,
                receiver,
                Long.toString(amount),
                Long.toString(nonce),
                Long.toString(timestamp)
            );
        }
    }

    record Block(
        long index,
        long timestamp,
        List<Transaction> transactions,
        String previousHash,
        long nonce,
        String hash
    ) {
        Block {
            transactions = List.copyOf(transactions);
            Objects.requireNonNull(previousHash);
            Objects.requireNonNull(hash);
        }
    }

    record LedgerPolicy(
        int proofDifficulty,
        int maximumTransactions,
        boolean requireAuthentication,
        long maximumFutureClockDrift
    ) {
        LedgerPolicy {
            if (
                proofDifficulty < 1 ||
                proofDifficulty > 5 ||
                maximumTransactions < 1 ||
                maximumFutureClockDrift < 0
            ) {
                throw new LedgerException("Invalid ledger policy");
            }
        }
    }

    interface TransactionAuthenticator {
        String sign(String identity, String payload);

        boolean verify(Transaction transaction);
    }

    static final class HmacAuthenticator
        implements TransactionAuthenticator {

        private final Map<String, byte[]> secrets = new HashMap<>();

        public void register(String identity, String secret) {
            if (
                identity == null ||
                identity.isBlank() ||
                secret == null ||
                secret.getBytes(StandardCharsets.UTF_8).length < 16
            ) {
                throw new AuthenticationException(
                    "Invalid identity credentials"
                );
            }

            if (secrets.containsKey(identity)) {
                throw new AuthenticationException(
                    "Identity already registered"
                );
            }

            secrets.put(
                identity,
                secret.getBytes(StandardCharsets.UTF_8)
            );
        }

        @Override
        public String sign(String identity, String payload) {
            byte[] key = secrets.get(identity);

            if (key == null) {
                throw new AuthenticationException("Unknown identity");
            }

            try {
                Mac mac = Mac.getInstance("HmacSHA256");

                mac.init(new SecretKeySpec(key, "HmacSHA256"));

                return HexFormat.of().formatHex(
                    mac.doFinal(
                        payload.getBytes(StandardCharsets.UTF_8)
                    )
                );

            } catch (Exception exception) {
                throw new AuthenticationException(
                    "Signing operation failed"
                );
            }
        }

        @Override
        public boolean verify(Transaction transaction) {
            try {
                String expected = sign(
                    transaction.sender(),
                    transaction.payload()
                );

                return MessageDigest.isEqual(
                    HexFormat.of().parseHex(expected),
                    HexFormat.of().parseHex(transaction.signature())
                );

            } catch (RuntimeException exception) {
                return false;
            }
        }
    }

    static final class TransactionService {
        private final TransactionAuthenticator authenticator;
        private final AtomicLong timestampSequence = new AtomicLong();

        TransactionService(TransactionAuthenticator authenticator) {
            this.authenticator = authenticator;
        }

        Transaction create(
            String sender,
            String receiver,
            long amount,
            long nonce
        ) {
            if (amount <= 0 || nonce < 0) {
                throw new LedgerException("Invalid transaction values");
            }

            long timestamp = Math.max(
                System.currentTimeMillis(),
                timestampSequence.incrementAndGet()
            );

            String id = UUID.randomUUID().toString();

            String payload = String.join(
                "|",
                id,
                sender,
                receiver,
                Long.toString(amount),
                Long.toString(nonce),
                Long.toString(timestamp)
            );

            return new Transaction(
                id,
                sender,
                receiver,
                amount,
                nonce,
                timestamp,
                authenticator.sign(sender, payload)
            );
        }
    }

    static final class LedgerValidator {
        private final TransactionAuthenticator authenticator;
        private final LedgerPolicy policy;

        LedgerValidator(
            TransactionAuthenticator authenticator,
            LedgerPolicy policy
        ) {
            this.authenticator = authenticator;
            this.policy = policy;
        }

        boolean verifySignature(Transaction tx) {
            return !policy.requireAuthentication() ||
                authenticator.verify(tx);
        }

        Map<String, Long> validateTransactions(
            List<Transaction> transactions,
            Map<String, Long> initialBalances,
            Map<String, Long> initialNonces,
            Set<String> previousIds
        ) {
            Map<String, Long> balances =
                new HashMap<>(initialBalances);

            Map<String, Long> nonces =
                new HashMap<>(initialNonces);

            Set<String> seen = new HashSet<>();

            for (Transaction tx : transactions) {
                if (
                    previousIds.contains(tx.id()) ||
                    !seen.add(tx.id())
                ) {
                    throw new LedgerException("Duplicate transaction");
                }

                if (!verifySignature(tx)) {
                    throw new AuthenticationException(
                        "Transaction authentication failed"
                    );
                }

                if (
                    tx.timestamp() >
                    System.currentTimeMillis() +
                    policy.maximumFutureClockDrift()
                ) {
                    throw new LedgerException(
                        "Transaction timestamp exceeds permitted drift"
                    );
                }

                long expected = nonces.getOrDefault(tx.sender(), 0L);

                if (tx.nonce() != expected) {
                    throw new LedgerException(
                        "Transaction nonce mismatch"
                    );
                }

                long available = balances.getOrDefault(
                    tx.sender(),
                    0L
                );

                if (available < tx.amount()) {
                    throw new LedgerException("Insufficient funds");
                }

                balances.put(
                    tx.sender(),
                    available - tx.amount()
                );

                balances.merge(
                    tx.receiver(),
                    tx.amount(),
                    Math::addExact
                );

                nonces.put(tx.sender(), Math.addExact(expected, 1));
            }

            return balances;
        }
    }

    static final class LedgerNode {
        private final String nodeId;
        private final LedgerPolicy policy;
        private final LedgerValidator validator;

        private List<Block> chain = new ArrayList<>();
        private final Map<String, Long> balances = new HashMap<>();
        private final Map<String, Long> confirmedNonces = new HashMap<>();
        private final Set<String> confirmedIds = new HashSet<>();
        private final Map<String, TransactionStatus> transactionStates =
            new HashMap<>();

        private final Map<String, Transaction> mempool =
            new HashMap<>();

        private NodeStatus status = NodeStatus.ACTIVE;

        LedgerNode(
            String nodeId,
            LedgerPolicy policy,
            LedgerValidator validator
        ) {
            if (nodeId == null || nodeId.isBlank()) {
                throw new LedgerException("Invalid node identity");
            }

            this.nodeId = nodeId;
            this.policy = policy;
            this.validator = validator;

            Block genesis = new Block(
                0,
                0,
                List.of(),
                "0".repeat(64),
                0,
                ""
            );

            chain.add(withCalculatedHash(genesis));
        }

        String id() {
            return nodeId;
        }

        NodeStatus status() {
            return status;
        }

        void setStatus(NodeStatus status) {
            this.status = Objects.requireNonNull(status);
        }

        List<Block> getChain() {
            return Collections.unmodifiableList(chain);
        }

        Block head() {
            return chain.get(chain.size() - 1);
        }

        long height() {
            return chain.size() - 1;
        }

        Map<String, Long> balances() {
            return Collections.unmodifiableMap(balances);
        }

        Map<String, TransactionStatus> transactionStates() {
            return Collections.unmodifiableMap(transactionStates);
        }

        void allocateGenesisBalance(String identity, long amount) {
            if (
                chain.size() != 1 ||
                identity == null ||
                identity.isBlank() ||
                amount < 0
            ) {
                throw new LedgerException("Invalid genesis allocation");
            }

            balances.put(identity, amount);
        }

        private String calculateHash(Block block) {
            StringBuilder content = new StringBuilder();

            content.append(block.index())
                .append('|')
                .append(block.timestamp())
                .append('|')
                .append(block.previousHash())
                .append('|')
                .append(block.nonce());

            block.transactions().forEach(tx ->
                content.append('|').append(tx.payload())
                    .append('|').append(tx.signature())
            );

            return sha256(content.toString());
        }

        private Block withCalculatedHash(Block block) {
            return new Block(
                block.index(),
                block.timestamp(),
                block.transactions(),
                block.previousHash(),
                block.nonce(),
                calculateHash(block)
            );
        }

        private static String sha256(String value) {
            try {
                MessageDigest digest =
                    MessageDigest.getInstance("SHA-256");

                return HexFormat.of().formatHex(
                    digest.digest(value.getBytes(StandardCharsets.UTF_8))
                );

            } catch (NoSuchAlgorithmException exception) {
                throw new LedgerException("SHA-256 unavailable");
            }
        }

        private Map<String, Long> currentNonces() {
            return new HashMap<>(confirmedNonces);
        }

        void submit(Transaction transaction) {
            if (status != NodeStatus.ACTIVE) {
                throw new LedgerException("Node is not active");
            }

            if (
                confirmedIds.contains(transaction.id()) ||
                mempool.containsKey(transaction.id())
            ) {
                throw new LedgerException("Duplicate transaction");
            }

            if (!validator.verifySignature(transaction)) {
                transactionStates.put(
                    transaction.id(),
                    TransactionStatus.REJECTED
                );

                throw new AuthenticationException(
                    "Transaction authentication failed"
                );
            }

            long expected = confirmedNonces.getOrDefault(
                transaction.sender(),
                0L
            );

            long reserved = 0;

            for (Transaction pending : mempool.values()) {
                if (pending.sender().equals(transaction.sender())) {
                    if (pending.nonce() != expected) {
                        throw new LedgerException(
                            "Pending nonce sequence invalid"
                        );
                    }

                    reserved = Math.addExact(reserved, pending.amount());
                    expected++;
                }
            }

            if (transaction.nonce() != expected) {
                throw new LedgerException("Unexpected transaction nonce");
            }

            long available = balances.getOrDefault(
                transaction.sender(),
                0L
            );

            if (available - reserved < transaction.amount()) {
                throw new LedgerException("Insufficient available funds");
            }

            mempool.put(transaction.id(), transaction);

            transactionStates.put(
                transaction.id(),
                TransactionStatus.PENDING
            );
        }

        Block mine() {
            if (status != NodeStatus.ACTIVE) {
                throw new LedgerException("Inactive validator");
            }

            if (mempool.isEmpty()) {
                throw new LedgerException("Mempool is empty");
            }

            List<Transaction> selected = mempool.values()
                .stream()
                .limit(policy.maximumTransactions())
                .collect(Collectors.toList());

            Map<String, Long> updatedBalances =
                validator.validateTransactions(
                    selected,
                    balances,
                    currentNonces(),
                    confirmedIds
                );

            long nonce = 0;

            Block block;

            String target = "0".repeat(policy.proofDifficulty());

            while (true) {
                block = withCalculatedHash(
                    new Block(
                        chain.size(),
                        System.currentTimeMillis(),
                        selected,
                        head().hash(),
                        nonce,
                        ""
                    )
                );

                if (block.hash().startsWith(target)) {
                    break;
                }

                nonce++;

                if (nonce == Long.MAX_VALUE) {
                    throw new LedgerException("Mining search exhausted");
                }
            }

            chain.add(block);

            balances.clear();
            balances.putAll(updatedBalances);

            for (Transaction tx : selected) {
                mempool.remove(tx.id());
                confirmedIds.add(tx.id());
                confirmedNonces.merge(tx.sender(), 1L, Math::addExact);

                transactionStates.put(
                    tx.id(),
                    TransactionStatus.CONFIRMED
                );
            }

            return block;
        }

        boolean validateChain() {
            if (chain.isEmpty()) return false;

            Map<String, Long> reconstructed = new HashMap<>();
            Map<String, Long> nonces = new HashMap<>();
            Set<String> ids = new HashSet<>();

            for (int i = 0; i < chain.size(); i++) {
                Block block = chain.get(i);

                if (
                    block.index() != i ||
                    !calculateHash(block).equals(block.hash())
                ) {
                    return false;
                }

                if (i == 0) {
                    if (
                        block.timestamp() != 0 ||
                        !block.transactions().isEmpty() ||
                        !block.previousHash().equals("0".repeat(64))
                    ) {
                        return false;
                    }

                    continue;
                }

                if (
                    !block.previousHash().equals(chain.get(i - 1).hash()) ||
                    !block.hash().startsWith(
                        "0".repeat(policy.proofDifficulty())
                    ) ||
                    block.transactions().size() >
                        policy.maximumTransactions()
                ) {
                    return false;
                }

                try {
                    Map<String, Long> updated =
                        validator.validateTransactions(
                            block.transactions(),
                            reconstructed,
                            nonces,
                            ids
                        );

                    reconstructed = updated;

                    for (Transaction tx : block.transactions()) {
                        ids.add(tx.id());
                        nonces.merge(tx.sender(), 1L, Math::addExact);
                    }

                } catch (RuntimeException exception) {
                    return false;
                }
            }

            return true;
        }

        void synchronize(List<Block> candidate) {
            if (candidate.size() <= chain.size()) return;

            List<Block> original = chain;

            chain = new ArrayList<>(candidate);

            if (!validateChain()) {
                chain = original;

                throw new ConsensusException(
                    "Candidate chain failed validation"
                );
            }

            balances.clear();
            confirmedIds.clear();
            confirmedNonces.clear();

            for (Block block : chain.subList(1, chain.size())) {
                for (Transaction tx : block.transactions()) {
                    balances.merge(
                        tx.sender(),
                        -tx.amount(),
                        Math::addExact
                    );

                    balances.merge(
                        tx.receiver(),
                        tx.amount(),
                        Math::addExact
                    );

                    confirmedIds.add(tx.id());

                    confirmedNonces.merge(
                        tx.sender(),
                        1L,
                        Math::addExact
                    );

                    transactionStates.put(
                        tx.id(),
                        TransactionStatus.CONFIRMED
                    );
                }
            }

            mempool.entrySet().removeIf(
                entry -> confirmedIds.contains(entry.getKey())
            );
        }
    }

    static final class ConsensusService {
        long synchronize(List<LedgerNode> nodes) {
            if (nodes == null || nodes.isEmpty()) {
                throw new ConsensusException("Network has no nodes");
            }

            List<LedgerNode> candidates = nodes.stream()
                .filter(node -> node.status() == NodeStatus.ACTIVE)
                .filter(LedgerNode::validateChain)
                .sorted((a, b) -> {
                    int heightComparison =
                        Long.compare(b.height(), a.height());

                    if (heightComparison != 0) {
                        return heightComparison;
                    }

                    return a.head().hash().compareTo(b.head().hash());
                })
                .toList();

            if (candidates.isEmpty()) {
                throw new ConsensusException("No valid active ledger");
            }

            LedgerNode leader = candidates.get(0);
            long updated = 0;

            for (int i = 1; i < candidates.size(); i++) {
                LedgerNode node = candidates.get(i);

                if (node.height() < leader.height()) {
                    node.synchronize(leader.getChain());
                    updated++;
                }
            }

            return updated;
        }
    }

    public static void main(String[] args) {
        try {
            HmacAuthenticator authenticator = new HmacAuthenticator();

            authenticator.register(
                "BANK_A",
                "bank-a-secret-key-2026"
            );

            authenticator.register(
                "BANK_B",
                "bank-b-secret-key-2026"
            );

            authenticator.register(
                "BANK_C",
                "bank-c-secret-key-2026"
            );

            LedgerPolicy policy = new LedgerPolicy(
                2,
                100,
                true,
                60000
            );

            LedgerValidator validator = new LedgerValidator(
                authenticator,
                policy
            );

            TransactionService transactionService =
                new TransactionService(authenticator);

            LedgerNode nodeA = new LedgerNode(
                "VALIDATOR_A",
                policy,
                validator
            );

            LedgerNode nodeB = new LedgerNode(
                "VALIDATOR_B",
                policy,
                validator
            );

            for (LedgerNode node : List.of(nodeA, nodeB)) {
                node.allocateGenesisBalance("BANK_A", 1000);
                node.allocateGenesisBalance("BANK_B", 500);
                node.allocateGenesisBalance("BANK_C", 100);
            }

            Transaction first = transactionService.create(
                "BANK_A",
                "BANK_B",
                150,
                0
            );

            Transaction second = transactionService.create(
                "BANK_B",
                "BANK_C",
                50,
                0
            );

            nodeA.submit(first);
            nodeA.submit(second);

            Block block = nodeA.mine();

            if (!nodeA.validateChain()) {
                throw new LedgerException("Primary chain invalid");
            }

            ConsensusService consensus = new ConsensusService();

            long synchronizedNodes = consensus.synchronize(
                List.of(nodeA, nodeB)
            );

            if (!nodeB.validateChain()) {
                throw new LedgerException("Replica chain invalid");
            }

            System.out.println("DISTRIBUTED LEDGER REPORT");
            System.out.println("Committed block: " + block.index());
            System.out.println("Block hash: " + block.hash());
            System.out.println("Primary height: " + nodeA.height());
            System.out.println("Replica height: " + nodeB.height());
            System.out.println(
                "Synchronized nodes: " + synchronizedNodes
            );

            System.out.println("Balances: " + nodeA.balances());

            System.out.println(
                "Transaction states: " + nodeA.transactionStates()
            );

            System.out.println(
                "Chain valid: " + nodeA.validateChain()
            );

            try {
                Transaction invalid = new Transaction(
                    UUID.randomUUID().toString(),
                    "BANK_A",
                    "BANK_C",
                    999999,
                    1,
                    System.currentTimeMillis(),
                    "invalid"
                );

                nodeA.submit(invalid);

            } catch (AuthenticationException exception) {
                System.out.println(
                    "Security rejection: " + exception.getMessage()
                );
            }

        } catch (RuntimeException exception) {
            System.err.println(
                "Ledger operation failed: " + exception.getMessage()
            );

            System.exit(1);
        }
    }
}
