// Day 109: watch-only wallet metadata model.
// Java 17: javac day_109_wallets.java && java day_109_wallets

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.HexFormat;
import java.util.Set;

public class day_109_wallets {
    record WatchOnlyWallet(String walletId, String network,
                           String publicKeyHex, String fingerprint,
                           boolean canSign) {}

    static WatchOnlyWallet create(String walletId, String network, String publicKeyHex) {
        if (walletId == null || walletId.isBlank())
            throw new IllegalArgumentException("Wallet identifier is required.");
        if (!Set.of("mainnet", "testnet", "regtest").contains(network))
            throw new IllegalArgumentException("Unsupported network label.");
        if (publicKeyHex == null || !publicKeyHex.matches("(?i)([0-9a-f]{2}){32,}"))
            throw new IllegalArgumentException("Public key must be even-length hex.");
        try {
            byte[] key = HexFormat.of().parseHex(publicKeyHex);
            byte[] digest = MessageDigest.getInstance("SHA-256").digest(key);
            String fingerprint = HexFormat.of().formatHex(digest).substring(0, 24);
            return new WatchOnlyWallet(walletId, network, publicKeyHex.toLowerCase(),
                    fingerprint, false);
        } catch (Exception exception) {
            throw new IllegalArgumentException("Unable to fingerprint public key.", exception);
        }
    }

    public static void main(String[] args) {
        String fixture = "04" + "11".repeat(32); // synthetic public-key fixture
        WatchOnlyWallet wallet = create("wallet-demo-01", "testnet", fixture);
        System.out.println("wallet_id=" + wallet.walletId());
        System.out.println("network=" + wallet.network());
        System.out.println("fingerprint=" + wallet.fingerprint());
        System.out.println("can_sign=" + wallet.canSign());
        System.out.println("private_key_stored=false");
    }
}
