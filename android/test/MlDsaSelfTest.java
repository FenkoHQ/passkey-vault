package nz.fenko.passkeyvault;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Paths;
import org.json.JSONArray;
import org.json.JSONObject;

// Holds the native ML-DSA signer to @noble/post-quantum's known answers
// (tests/fixtures/ml-dsa-kat.json): same public key, same signature bytes.
public final class MlDsaSelfTest {
    public static void main(String[] args) throws Exception {
        String json = new String(Files.readAllBytes(Paths.get(args[0])), StandardCharsets.UTF_8);
        JSONArray cases = new JSONObject(json).getJSONArray("cases");

        for (int i = 0; i < cases.length(); i++) {
            JSONObject entry = cases.getJSONObject(i);
            int algorithm = entry.getInt("algorithm");
            byte[] seed = unhex(entry.getString("seed"));
            byte[] message = unhex(entry.getString("message"));
            byte[] rnd = unhex(entry.getString("rnd"));
            String label = "case " + i + " (alg " + algorithm + ")";

            require(MlDsa.isMlDsa(algorithm), label + ": not recognised as ML-DSA");
            require(hex(MlDsa.publicKey(algorithm, seed)).equals(entry.getString("publicKey")),
                    label + ": public key differs");
            require(hex(MlDsa.sign(algorithm, seed, message, rnd)).equals(entry.getString("signature")),
                    label + ": signature differs");
        }

        // Hedged signing draws fresh randomness: two signatures differ.
        byte[] seed = new byte[MlDsa.SEED_BYTES];
        byte[] first = MlDsa.sign(MlDsa.ML_DSA_65, seed, new byte[] {1});
        byte[] second = MlDsa.sign(MlDsa.ML_DSA_65, seed, new byte[] {1});
        require(!hex(first).equals(hex(second)), "hedged signatures repeat");

        require(!MlDsa.isMlDsa(-7) && !MlDsa.isMlDsa(-50), "only ML-DSA-44 and -65 are signed");
        expectFailure(() -> MlDsa.sign(-50, new byte[MlDsa.SEED_BYTES], new byte[0]), "ML-DSA-87 signed");
        expectFailure(() -> MlDsa.sign(MlDsa.ML_DSA_44, new byte[64], new byte[0]), "64-byte seed accepted");

        System.out.println("ML-DSA self-test passed: " + cases.length() + " known answers");
    }

    private interface Action {
        void run() throws Exception;
    }

    private static void expectFailure(Action action, String message) {
        try {
            action.run();
        } catch (Exception expected) {
            return;
        }
        throw new AssertionError(message);
    }

    private static String hex(byte[] input) {
        StringBuilder out = new StringBuilder();
        for (byte b : input) {
            out.append(String.format("%02x", b & 0xff));
        }
        return out.toString();
    }

    private static byte[] unhex(String value) {
        byte[] out = new byte[value.length() / 2];
        for (int i = 0; i < out.length; i++) {
            out[i] = (byte) Integer.parseInt(value.substring(2 * i, 2 * i + 2), 16);
        }
        return out;
    }

    private static void require(boolean condition, String message) {
        if (!condition) {
            throw new AssertionError(message);
        }
    }
}
