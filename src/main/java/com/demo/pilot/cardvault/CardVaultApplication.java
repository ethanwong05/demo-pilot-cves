package com.demo.pilot.cardvault;

import org.springframework.boot.SpringApplication;
import org.springframework.boot.autoconfigure.SpringBootApplication;

/**
 * DELIBERATELY VULNERABLE demo application. Synthetic data only. Localhost only.
 * See WEAKNESSES.md for the catalog of seeded code weaknesses.
 */
@SpringBootApplication
public class CardVaultApplication {

    public static void main(String[] args) {
        SpringApplication.run(CardVaultApplication.class, args);
    }
}
