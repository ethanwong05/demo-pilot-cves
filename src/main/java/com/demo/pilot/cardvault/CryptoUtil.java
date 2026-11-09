package com.demo.pilot.cardvault;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.Base64;
import java.util.Random;

import javax.crypto.Cipher;
import javax.crypto.spec.SecretKeySpec;

public final class CryptoUtil {

    /** WEAKNESS W03 (CWE-327/CWE-328): MD5 for password hashing and token signing, no salt. */
    public static String md5(String input) {
        try {
            MessageDigest md = MessageDigest.getInstance("MD5");
            byte[] d = md.digest(input.getBytes(StandardCharsets.UTF_8));
            StringBuilder sb = new StringBuilder();
            for (byte b : d) {
                sb.append(String.format("%02x", b));
            }
            return sb.toString();
        } catch (Exception e) {
            throw new IllegalStateException(e);
        }
    }

    /** WEAKNESS W04 (CWE-327): single DES in ECB mode with a hardcoded key to "encrypt" card numbers. */
    public static String encryptPan(String pan) {
        try {
            Cipher c = Cipher.getInstance("DES/ECB/PKCS5Padding");
            c.init(Cipher.ENCRYPT_MODE, new SecretKeySpec(AppSecrets.DES_KEY.getBytes(StandardCharsets.UTF_8), "DES"));
            return Base64.getEncoder().encodeToString(c.doFinal(pan.getBytes(StandardCharsets.UTF_8)));
        } catch (Exception e) {
            throw new IllegalStateException(e);
        }
    }

    public static String decryptPan(String enc) {
        try {
            Cipher c = Cipher.getInstance("DES/ECB/PKCS5Padding");
            c.init(Cipher.DECRYPT_MODE, new SecretKeySpec(AppSecrets.DES_KEY.getBytes(StandardCharsets.UTF_8), "DES"));
            return new String(c.doFinal(Base64.getDecoder().decode(enc)), StandardCharsets.UTF_8);
        } catch (Exception e) {
            throw new IllegalStateException(e);
        }
    }

    /** WEAKNESS W05 (CWE-330/CWE-338): predictable authorization codes from java.util.Random. */
    public static String authCode() {
        Random r = new Random();
        return String.format("%06d", r.nextInt(1000000));
    }

    private CryptoUtil() {
    }
}
