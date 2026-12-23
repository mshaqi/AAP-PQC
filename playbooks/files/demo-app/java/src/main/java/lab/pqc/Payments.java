package lab.pqc;

import java.nio.charset.StandardCharsets;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.security.Signature;
import javax.crypto.Cipher;
import javax.crypto.KeyGenerator;
import javax.crypto.SecretKey;
import javax.crypto.spec.GCMParameterSpec;

/** Payments signer - demo code for the AAP-PQC lab (classical crypto on purpose). */
public final class Payments {

    private Payments() {
    }

    /** Quantum-vulnerable: RSA-2048 (replace with ML-DSA). */
    static KeyPair signingKey() throws Exception {
        KeyPairGenerator kpg = KeyPairGenerator.getInstance("RSA");
        kpg.initialize(2048);
        return kpg.generateKeyPair();
    }

    static byte[] sign(KeyPair kp, byte[] payload) throws Exception {
        Signature s = Signature.getInstance("SHA256withRSA");
        s.initSign(kp.getPrivate());
        s.update(payload);
        return s.sign();
    }

    /** AES-256-GCM is fine against quantum attacks. */
    static byte[] encrypt(byte[] record) throws Exception {
        KeyGenerator kg = KeyGenerator.getInstance("AES");
        kg.init(256);
        SecretKey key = kg.generateKey();
        byte[] iv = new byte[12];
        new SecureRandom().nextBytes(iv);
        Cipher c = Cipher.getInstance("AES/GCM/NoPadding");
        c.init(Cipher.ENCRYPT_MODE, key, new GCMParameterSpec(128, iv));
        return c.doFinal(record);
    }

    static byte[] digest(byte[] data) throws Exception {
        return MessageDigest.getInstance("SHA-256").digest(data);
    }

    public static void main(String[] args) throws Exception {
        byte[] p = "pay 100 to vendor 42".getBytes(StandardCharsets.UTF_8);
        System.out.println(sign(signingKey(), p).length + encrypt(p).length + digest(p).length);
    }
}
