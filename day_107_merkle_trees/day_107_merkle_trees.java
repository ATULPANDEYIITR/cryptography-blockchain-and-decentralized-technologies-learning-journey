import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HexFormat;
import java.util.List;

/**
 * Merkle Tree implementation using Java 17.
 *
 * Supports:
 * - SHA-256 leaf and internal-node hashing.
 * - Merkle root calculation.
 * - Inclusion proof generation.
 * - Inclusion proof verification.
 * - Empty-tree handling.
 */
public class MerkleTree {

    private static final HexFormat HEX = HexFormat.of();
    private static final int HASH_SIZE = 32;

    private final List<String> leaves;
    private final List<List<byte[]>> levels;
    private final byte[] root;

    public record ProofStep(String sibling, boolean siblingIsLeft) {}

    public MerkleTree(List<String> inputLeaves) {
        if (inputLeaves == null) {
            throw new IllegalArgumentException("Leaves cannot be null.");
        }

        if (inputLeaves.stream().anyMatch(value -> value == null)) {
            throw new IllegalArgumentException("Null leaves are not allowed.");
        }

        this.leaves = List.copyOf(inputLeaves);
        this.levels = new ArrayList<>();

        if (leaves.isEmpty()) {
            this.root = sha256(new byte[]{0x02});
            return;
        }

        List<byte[]> firstLevel = new ArrayList<>();

        for (String leaf : leaves) {
            firstLevel.add(hashLeaf(leaf));
        }

        levels.add(firstLevel);

        while (levels.get(levels.size() - 1).size() > 1) {
            List<byte[]> current = levels.get(levels.size() - 1);
            List<byte[]> next = new ArrayList<>();

            for (int i = 0; i < current.size(); i += 2) {
                byte[] left = current.get(i);

                byte[] right = i + 1 < current.size()
                        ? current.get(i + 1)
                        : left;

                next.add(hashNode(left, right));
            }

            levels.add(next);
        }

        root = levels.get(levels.size() - 1).get(0).clone();
    }

    private static byte[] sha256(byte[] input) {
        try {
            return MessageDigest
                    .getInstance("SHA-256")
                    .digest(input);
        } catch (NoSuchAlgorithmException exception) {
            throw new IllegalStateException(
                    "SHA-256 is unavailable.",
                    exception
            );
        }
    }

    private static byte[] hashLeaf(String data) {
        byte[] content = data.getBytes(StandardCharsets.UTF_8);
        byte[] input = new byte[content.length + 1];

        input[0] = 0x00;
        System.arraycopy(content, 0, input, 1, content.length);

        return sha256(input);
    }

    private static byte[] hashNode(byte[] left, byte[] right) {
        if (left.length != HASH_SIZE || right.length != HASH_SIZE) {
            throw new IllegalArgumentException("Invalid hash length.");
        }

        byte[] input = new byte[65];

        input[0] = 0x01;

        System.arraycopy(left, 0, input, 1, HASH_SIZE);
        System.arraycopy(right, 0, input, 33, HASH_SIZE);

        return sha256(input);
    }

    public String getRoot() {
        return HEX.formatHex(root);
    }

    public List<ProofStep> getProof(int index) {
        if (index < 0 || index >= leaves.size()) {
            throw new IndexOutOfBoundsException(
                    "Leaf index out of range."
            );
        }

        List<ProofStep> proof = new ArrayList<>();
        int position = index;

        for (int level = 0; level < levels.size() - 1; level++) {
            List<byte[]> current = levels.get(level);

            int siblingIndex = position ^ 1;

            if (siblingIndex >= current.size()) {
                siblingIndex = position;
            }

            proof.add(new ProofStep(
                    HEX.formatHex(current.get(siblingIndex)),
                    siblingIndex < position
            ));

            position /= 2;
        }

        return List.copyOf(proof);
    }

    public static boolean verify(
            String data,
            List<ProofStep> proof,
            String expectedRoot
    ) {
        try {
            if (data == null || proof == null || expectedRoot == null) {
                return false;
            }

            if (!expectedRoot.matches("[0-9a-fA-F]{64}")) {
                return false;
            }

            byte[] current = hashLeaf(data);

            for (ProofStep step : proof) {
                if (step == null || step.sibling() == null ||
                        !step.sibling().matches("[0-9a-fA-F]{64}")) {
                    return false;
                }

                byte[] sibling = HEX.parseHex(step.sibling());

                current = step.siblingIsLeft()
                        ? hashNode(sibling, current)
                        : hashNode(current, sibling);
            }

            byte[] expected = HEX.parseHex(expectedRoot);

            return MessageDigest.isEqual(current, expected);

        } catch (IllegalArgumentException exception) {
            return false;
        }
    }

    public static void main(String[] args) {
        try {
            List<String> leaves = new ArrayList<>();
            Integer proofIndex = null;

            for (int i = 0; i < args.length; i++) {
                if (args[i].equals("--proof")) {
                    if (i + 1 >= args.length) {
                        throw new IllegalArgumentException(
                                "--proof requires an index."
                        );
                    }

                    proofIndex = Integer.parseInt(args[++i]);

                    if (proofIndex < 0) {
                        throw new IllegalArgumentException(
                                "Proof index cannot be negative."
                        );
                    }
                } else {
                    leaves.add(args[i]);
                }
            }

            MerkleTree tree = new MerkleTree(leaves);

            StringBuilder output = new StringBuilder();

            output.append("{\n");
            output.append("  \"leaf_count\": ").append(leaves.size()).append(",\n");
            output.append("  \"root\": \"").append(tree.getRoot()).append("\",\n");
            output.append("  \"empty\": ").append(leaves.isEmpty());

            if (proofIndex != null) {
                List<ProofStep> proof = tree.getProof(proofIndex);

                output.append(",\n  \"proof_index\": ").append(proofIndex);
                output.append(",\n  \"leaf\": \"")
                        .append(escapeJson(leaves.get(proofIndex)))
                        .append("\"");

                output.append(",\n  \"proof\": [");

                for (int i = 0; i < proof.size(); i++) {
                    ProofStep step = proof.get(i);

                    output.append(i == 0 ? "\n" : ",\n");

                    output.append("    {\"sibling\": \"")
                            .append(step.sibling())
                            .append("\", \"sibling_is_left\": ")
                            .append(step.siblingIsLeft())
                            .append("}");
                }

                output.append("\n  ]");

                output.append(",\n  \"verified\": ")
                        .append(verify(
                                leaves.get(proofIndex),
                                proof,
                                tree.getRoot()
                        ));
            }

            boolean allVerified = true;

            for (int i = 0; i < leaves.size(); i++) {
                if (!verify(
                        leaves.get(i),
                        tree.getProof(i),
                        tree.getRoot()
                )) {
                    allVerified = false;
                    break;
                }
            }

            output.append(",\n  \"all_leaves_verified\": ")
                    .append(allVerified);

            output.append("\n}");

            System.out.println(output);

        } catch (Exception exception) {
            System.err.println("Error: " + exception.getMessage());
            System.exit(1);
        }
    }

    private static String escapeJson(String value) {
        StringBuilder result = new StringBuilder();

        for (char c : value.toCharArray()) {
            switch (c) {
                case '"' -> result.append("\\\"");
                case '\\' -> result.append("\\\\");
                case '\n' -> result.append("\\n");
                case '\r' -> result.append("\\r");
                case '\t' -> result.append("\\t");
                default -> {
                    if (c < 0x20) {
                        result.append(String.format("\\u%04x", (int) c));
                    } else {
                        result.append(c);
                    }
                }
            }
        }

        return result.toString();
    }
}
