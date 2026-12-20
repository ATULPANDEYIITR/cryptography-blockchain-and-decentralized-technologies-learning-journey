// Day 120: toy Schnorr-style proof verification and PQC role inventory.
// Java 17: javac day_120_zero_knowledge_proofs_post_quantum_cryptography_and_integration.java
// WARNING: p=23 and q=11 are intentionally insecure teaching parameters.

import java.math.BigInteger;
import java.security.SecureRandom;
import java.util.HexFormat;
import java.util.List;

public class day_120_zero_knowledge_proofs_post_quantum_cryptography_and_integration {
    static final BigInteger P = BigInteger.valueOf(23);
    static final BigInteger Q = BigInteger.valueOf(11);
    static final BigInteger G = BigInteger.valueOf(2);
    static final SecureRandom RANDOM = new SecureRandom();

    record Proof(BigInteger publicValue, BigInteger commitment,
                 BigInteger challenge, BigInteger response) {}

    static Proof createToyProof(BigInteger secret) {
        if (secret.signum() <= 0 || secret.compareTo(Q) >= 0)
            throw new IllegalArgumentException("Secret outside scalar range.");
        if (!G.modPow(Q, P).equals(BigInteger.ONE))
            throw new IllegalStateException("Unexpected subgroup order.");

        BigInteger nonce = new BigInteger(Q.bitLength(), RANDOM)
                .mod(Q.subtract(BigInteger.ONE)).add(BigInteger.ONE);
        BigInteger challenge = new BigInteger(Q.bitLength(), RANDOM).mod(Q);
        BigInteger publicValue = G.modPow(secret, P);
        BigInteger commitment = G.modPow(nonce, P);
        BigInteger response = nonce.add(challenge.multiply(secret)).mod(Q);
        return new Proof(publicValue, commitment, challenge, response);
    }

    static boolean verify(Proof proof) {
        if (proof == null || proof.publicValue().signum() <= 0 ||
                proof.publicValue().compareTo(P) >= 0 ||
                proof.commitment().signum() <= 0 ||
                proof.commitment().compareTo(P) >= 0 ||
                proof.challenge().signum() < 0 || proof.challenge().compareTo(Q) >= 0 ||
                proof.response().signum() < 0 || proof.response().compareTo(Q) >= 0)
            return false;
        BigInteger left = G.modPow(proof.response(), P);
        BigInteger right = proof.commitment()
                .multiply(proof.publicValue().modPow(proof.challenge(), P)).mod(P);
        return left.equals(right);
    }

    public static void main(String[] args) {
        Proof proof = createToyProof(BigInteger.valueOf(7));
        System.out.println("proof=" + proof);
        System.out.println("proof_verifies=" + verify(proof));
        Proof altered = new Proof(proof.publicValue(), proof.commitment(),
                proof.challenge(), proof.response().add(BigInteger.ONE).mod(Q));
        System.out.println("altered_response_rejected=" + !verify(altered));
        System.out.println("PQC roles:");
        List.of("FIPS 203 ML-KEM: key encapsulation",
                "FIPS 204 ML-DSA: digital signatures",
                "FIPS 205 SLH-DSA: stateless hash-based signatures")
                .forEach(System.out::println);
        System.out.println("WARNING: tiny group parameters are not secure.");
    }
}
