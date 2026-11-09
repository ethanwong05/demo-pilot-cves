package com.demo.pilot.cardvault;

/**
 * WEAKNESS W02 (CWE-798): hardcoded secrets. All values are fake and for demo scanning only.
 */
public final class AppSecrets {

    /** 8-byte DES key used to "protect" card numbers. */
    public static final String DES_KEY = "vault123";

    /** Token signing secret. */
    public static final String TOKEN_SECRET = "s3cr3t-signing-key-do-not-share";

    /** Built-in administrator password. */
    public static final String ADMIN_PASSWORD = "admin123!";

    /** Example cloud access key (AWS documentation sample value, not a real credential). */
    public static final String AWS_ACCESS_KEY_ID = "AKIAIOSFODNN7EXAMPLE";
    public static final String AWS_SECRET_ACCESS_KEY = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY";

    private AppSecrets() {
    }
}
