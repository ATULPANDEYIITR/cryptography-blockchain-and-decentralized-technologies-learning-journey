// Day 110: Base58Check-style address encoding.
// Compile: javac day_110_blockchain_addresses_and_keys.java

import java.math.BigInteger;
import java.security.MessageDigest;
import java.util.Arrays;

public class day_110_blockchain_addresses_and_keys {
    static final String ALPHABET = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";

    static byte[] sha256(byte[] input) {
        try { return MessageDigest.getInstance("SHA-256").digest(input); }
        catch (Exception e) { throw new IllegalStateException(e); }
    }
    static byte[] checksum(byte[] input) {
        return Arrays.copyOf(sha256(sha256(input)), 4);
    }
    static String encode(byte[] input) {
        int zeros = 0;
        while (zeros < input.length && input[zeros] == 0) zeros++;
        BigInteger number = new BigInteger(1, input);
        StringBuilder output = new StringBuilder();
        BigInteger base = BigInteger.valueOf(58);
        while (number.signum() > 0) {
            BigInteger[] parts = number.divideAndRemainder(base);
            output.append(ALPHABET.charAt(parts[1].intValue()));
            number = parts[0];
        }
        output.reverse();
        return "1".repeat(zeros) + output;
    }
    static byte[] decode(String text) {
        if (text == null || text.isEmpty()) throw new IllegalArgumentException("Empty address.");
        BigInteger value = BigInteger.ZERO, base = BigInteger.valueOf(58);
        for (char c : text.toCharArray()) {
            int digit = ALPHABET.indexOf(c);
            if (digit < 0) throw new IllegalArgumentException("Invalid Base58 character.");
            value = value.multiply(base).add(BigInteger.valueOf(digit));
        }
        byte[] raw = value.signum() == 0 ? new byte[0] : value.toByteArray();
        if (raw.length > 0 && raw[0] == 0) raw = Arrays.copyOfRange(raw, 1, raw.length);
        int zeros = 0;
        while (zeros < text.length() && text.charAt(zeros) == '1') zeros++;
        byte[] result = new byte[zeros + raw.length];
        System.arraycopy(raw, 0, result, zeros, raw.length);
        return result;
    }
    static String makeAddress(int version, byte[] payload) {
        if (version < 0 || version > 255 || payload.length != 20)
            throw new IllegalArgumentException("Invalid version or payload length.");
        byte[] body = new byte[21];
        body[0] = (byte) version;
        System.arraycopy(payload, 0, body, 1, 20);
        byte[] all = Arrays.copyOf(body, 25);
        System.arraycopy(checksum(body), 0, all, 21, 4);
        return encode(all);
    }
    static boolean verify(String address) {
        byte[] decoded = decode(address);
        if (decoded.length != 25) return false;
        byte[] body = Arrays.copyOf(decoded, 21);
        return MessageDigest.isEqual(Arrays.copyOfRange(decoded, 21, 25), checksum(body));
    }
    public static void main(String[] args) {
        byte[] payload = new byte[20];
        Arrays.fill(payload, (byte) 0x11);
        String address = makeAddress(0x6f, payload);
        System.out.println("address=" + address);
        System.out.println("checksum_valid=" + verify(address));
    }
}
