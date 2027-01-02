import javax.crypto.AEADBadTagException;
import javax.crypto.Cipher;
import javax.crypto.SecretKey;
import javax.crypto.SecretKeyFactory;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.PBEKeySpec;
import javax.crypto.spec.SecretKeySpec;
import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.DataInputStream;
import java.io.DataOutputStream;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.SecureRandom;
import java.util.Arrays;
import java.util.Base64;

/** Keys, and sealed messages that can be neither read nor changed without the key. */
final class CryptoUtil {
    private static final SecureRandom RANDOM = new SecureRandom();
    private static final int NONCE = 12;
    private static final int TAG = 16;
    private static final int ROUNDS = 600_000;  // makes each password guess slow

    private CryptoUtil() {
    }

    static byte[] random(int size) {
        byte[] bytes = new byte[size];
        RANDOM.nextBytes(bytes);
        return bytes;
    }

    static SecretKey newKey() {
        return new SecretKeySpec(random(32), "AES");
    }

    /** The user's long-term key. The salt is the realm and the name, as in real Kerberos, so the client can work it out alone. */
    static SecretKey keyFromPassword(String username, char[] password) {
        PBEKeySpec spec = new PBEKeySpec(password, (Protocol.REALM + username).getBytes(StandardCharsets.UTF_8), ROUNDS, 256);
        try {
            return new SecretKeySpec(SecretKeyFactory.getInstance("PBKDF2WithHmacSHA256").generateSecret(spec).getEncoded(), "AES");
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException(e);
        } finally {
            spec.clearPassword();
        }
    }

    static String toText(SecretKey key) {
        return Base64.getEncoder().encodeToString(key.getEncoded());
    }

    static SecretKey fromText(String text) {
        return new SecretKeySpec(Base64.getDecoder().decode(text), "AES");
    }

    /**
     * Encrypts the fields with AES-GCM. The purpose isn't secret, but it has to match when the message is opened,
     * so a message made for one step can't be passed off as another.
     */
    static byte[] seal(SecretKey key, String purpose, String... fields) {
        byte[] nonce = random(NONCE);
        try {
            byte[] sealed = cipher(Cipher.ENCRYPT_MODE, key, nonce, purpose).doFinal(pack(fields));
            byte[] message = Arrays.copyOf(nonce, NONCE + sealed.length);
            System.arraycopy(sealed, 0, message, NONCE, sealed.length);
            return message;
        } catch (GeneralSecurityException | IOException e) {
            throw new IllegalStateException(e);
        }
    }

    /** Returns the fields, or refuses the message if anything about it is wrong. */
    static String[] open(SecretKey key, String purpose, byte[] message) {
        if (message.length < NONCE + TAG) throw new SecurityException("The " + purpose + " was changed or has the wrong key");
        try {
            byte[] nonce = Arrays.copyOf(message, NONCE);
            return unpack(cipher(Cipher.DECRYPT_MODE, key, nonce, purpose).doFinal(message, NONCE, message.length - NONCE));
        } catch (AEADBadTagException e) {
            throw new SecurityException("The " + purpose + " was changed or has the wrong key");
        } catch (GeneralSecurityException | IOException e) {
            throw new IllegalStateException(e);
        }
    }

    private static Cipher cipher(int mode, SecretKey key, byte[] nonce, String purpose) throws GeneralSecurityException {
        Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
        cipher.init(mode, key, new GCMParameterSpec(TAG * 8, nonce));
        cipher.updateAAD(purpose.getBytes(StandardCharsets.UTF_8));
        return cipher;
    }

    // Each field is stored with its length, so a name can't spill over into the next field
    private static byte[] pack(String... fields) throws IOException {
        ByteArrayOutputStream bytes = new ByteArrayOutputStream();
        DataOutputStream out = new DataOutputStream(bytes);
        out.writeInt(fields.length);
        for (String field : fields) out.writeUTF(field);
        return bytes.toByteArray();
    }

    private static String[] unpack(byte[] bytes) throws IOException {
        DataInputStream in = new DataInputStream(new ByteArrayInputStream(bytes));
        String[] fields = new String[in.readInt()];
        for (int i = 0; i < fields.length; i++) fields[i] = in.readUTF();
        return fields;
    }
}
