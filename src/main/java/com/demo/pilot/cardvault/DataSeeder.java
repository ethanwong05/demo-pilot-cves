package com.demo.pilot.cardvault;

import java.io.File;
import java.io.FileWriter;
import java.math.BigDecimal;

import org.springframework.boot.CommandLineRunner;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.stereotype.Component;

/**
 * Seeds synthetic users and cards. PANs are well-known public test numbers.
 */
@Component
public class DataSeeder implements CommandLineRunner {

    private final JdbcTemplate jdbc;

    public DataSeeder(JdbcTemplate jdbc) {
        this.jdbc = jdbc;
    }

    @Override
    public void run(String... args) throws Exception {
        Integer users = jdbc.queryForObject("SELECT COUNT(*) FROM users", Integer.class);
        if (users != null && users > 0) {
            return;
        }
        user(1, "admin", AppSecrets.ADMIN_PASSWORD, "ADMIN");
        user(2, "alice", "alice2024", "USER");
        user(3, "bob", "bob2024", "USER");

        card(1, "alice", "Alice Example", "4111111111111111", "123", "12/29", "VISA", "5000.00");
        card(2, "alice", "Alice Example", "5555555555554444", "456", "06/28", "MASTERCARD", "2500.00");
        card(3, "bob", "Bob Sample", "378282246310005", "7890", "03/30", "AMEX", "10000.00");
        card(4, "bob", "Bob Sample", "6011111111111117", "321", "09/27", "DISCOVER", "1500.00");

        File dir = new File("exports");
        dir.mkdirs();
        try (FileWriter w = new FileWriter(new File(dir, "statement-sample.txt"))) {
            w.write("Sample statement export (synthetic data)\n");
        }
    }

    private void user(int id, String name, String password, String role) {
        jdbc.update("INSERT INTO users (id, username, password_md5, role) VALUES (?, ?, ?, ?)",
                id, name, CryptoUtil.md5(password), role);
    }

    private void card(int id, String owner, String holder, String pan, String cvv, String exp, String brand,
            String limit) {
        jdbc.update("INSERT INTO cards (id, owner_username, holder_name, pan_enc, cvv, expiry, brand, credit_limit) "
                + "VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                id, owner, holder, CryptoUtil.encryptPan(pan), cvv, exp, brand, new BigDecimal(limit));
    }
}
