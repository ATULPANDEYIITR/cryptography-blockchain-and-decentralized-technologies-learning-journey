// Day 116: bounded proof-of-work search and proof verification.
// Java 17: javac day_116_proof_of_work_and_mining.java

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.HexFormat;

public class day_116_proof_of_work_and_mining {
    record Proof(long nonce, String digest, long attempts) {}
    static String hash(String header, long nonce) {
        if (header == null || header.isBlank() || nonce < 0)
            throw new IllegalArgumentException("Invalid header or nonce.");
        try {
            return HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256")
                    .digest((header + "|" + nonce).getBytes(StandardCharsets.UTF_8)));
        } catch (Exception e) { throw new IllegalStateException(e); }
    }
    static Proof mine(String header, int difficulty, long maxNonce) {
        if (difficulty < 0 || difficulty > 5 || maxNonce <= 0)
            throw new IllegalArgumentException("Invalid search configuration.");
        String target = "0".repeat(difficulty);
        for (long nonce = 0; nonce < maxNonce; nonce++) {
            String digest = hash(header, nonce);
            if (digest.startsWith(target)) return new Proof(nonce, digest, nonce + 1);
        }
        throw new IllegalStateException("Search limit exhausted.");
    }
    static boolean verify(String header, Proof proof, int difficulty) {
        if (proof == null || difficulty < 0 || difficulty > 5) return false;
        String digest = hash(header, proof.nonce());
        return digest.equals(proof.digest()) && digest.startsWith("0".repeat(difficulty));
    }
    public static void main(String[] args) {
        String header = "previous=000abc|merkle=123def|timestamp=1700000000";
        Proof proof = mine(header, 3, 2_000_000);
        System.out.println("nonce=" + proof.nonce());
        System.out.println("digest=" + proof.digest());
        System.out.println("attempts=" + proof.attempts());
        System.out.println("valid=" + verify(header, proof, 3));
        System.out.println("tamper_rejected=" + !verify(header + "|altered", proof, 3));
    }
}
