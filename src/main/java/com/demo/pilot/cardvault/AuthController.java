package com.demo.pilot.cardvault;

import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

import org.apache.logging.log4j.LogManager;
import org.apache.logging.log4j.Logger;
import org.springframework.http.HttpStatus;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;
import org.springframework.web.server.ResponseStatusException;

@RestController
@RequestMapping("/api")
public class AuthController {

    private static final Logger LOG = LogManager.getLogger(AuthController.class);

    private final JdbcTemplate jdbc;

    public AuthController(JdbcTemplate jdbc) {
        this.jdbc = jdbc;
    }

    /** Token = username.md5(username + secret). WEAKNESS W03: MD5-based token, no expiry. */
    public static String tokenFor(String username) {
        return username + "." + CryptoUtil.md5(username + AppSecrets.TOKEN_SECRET);
    }

    /** Returns the authenticated username or throws 401. */
    public static String requireUser(String authorization) {
        if (authorization == null || !authorization.startsWith("Bearer ")) {
            throw new ResponseStatusException(HttpStatus.UNAUTHORIZED, "Missing token");
        }
        String token = authorization.substring(7);
        int dot = token.indexOf('.');
        if (dot < 1 || !tokenFor(token.substring(0, dot)).equals(token)) {
            throw new ResponseStatusException(HttpStatus.UNAUTHORIZED, "Bad token");
        }
        return token.substring(0, dot);
    }

    @PostMapping("/login")
    public Map<String, Object> login(@RequestBody Map<String, String> body) {
        String username = body.get("username");
        String password = body.get("password");
        List<Map<String, Object>> rows = jdbc.queryForList(
                "SELECT role FROM users WHERE username = ? AND password_md5 = ?",
                username, CryptoUtil.md5(String.valueOf(password)));
        if (rows.isEmpty()) {
            // WEAKNESS W08 (CWE-117/CWE-502 family, Log4Shell): untrusted input logged through vulnerable Log4j 2.14.1
            LOG.error("Failed login for user: " + username);
            throw new ResponseStatusException(HttpStatus.UNAUTHORIZED, "Invalid credentials");
        }
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("token", tokenFor(username));
        out.put("role", rows.get(0).get("role"));
        return Collections.unmodifiableMap(out);
    }
}
