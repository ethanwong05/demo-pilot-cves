package com.demo.pilot.cardvault;

import java.math.BigDecimal;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.http.HttpStatus;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestHeader;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;
import org.springframework.web.server.ResponseStatusException;

@RestController
@RequestMapping("/api")
public class CardController {

    private static final Logger LOG = LoggerFactory.getLogger(CardController.class);

    private final JdbcTemplate jdbc;

    public CardController(JdbcTemplate jdbc) {
        this.jdbc = jdbc;
    }

    /** WEAKNESS W01 (CWE-89): SQL injection via string concatenation. */
    @GetMapping("/cards/search")
    public List<Map<String, Object>> search(@RequestHeader(value = "Authorization", required = false) String auth,
            @RequestParam String holder) {
        AuthController.requireUser(auth);
        String sql = "SELECT id, holder_name, pan_enc, cvv, expiry, brand FROM cards WHERE holder_name LIKE '%"
                + holder + "%'";
        return jdbc.queryForList(sql);
    }

    /** WEAKNESS W06 (CWE-639): IDOR. Any authenticated user can read any card, full PAN and CVV included. */
    @GetMapping("/cards/{id}")
    public Map<String, Object> get(@RequestHeader(value = "Authorization", required = false) String auth,
            @PathVariable int id) {
        AuthController.requireUser(auth);
        List<Map<String, Object>> rows = jdbc.queryForList("SELECT * FROM cards WHERE id = ?", id);
        if (rows.isEmpty()) {
            throw new ResponseStatusException(HttpStatus.NOT_FOUND, "No such card");
        }
        Map<String, Object> card = new LinkedHashMap<>(rows.get(0));
        card.put("pan", CryptoUtil.decryptPan((String) card.remove("PAN_ENC")));
        return card;
    }

    /** WEAKNESS W07 (CWE-532/CWE-312): full PAN and CVV written to logs; CVV persisted after authorization. */
    @PostMapping("/cards")
    public Map<String, Object> create(@RequestHeader(value = "Authorization", required = false) String auth,
            @RequestBody Map<String, String> body) {
        String owner = AuthController.requireUser(auth);
        LOG.info("Creating card for {} pan={} cvv={}", owner, body.get("pan"), body.get("cvv"));
        Integer next = jdbc.queryForObject("SELECT COALESCE(MAX(id), 0) + 1 FROM cards", Integer.class);
        jdbc.update("INSERT INTO cards (id, owner_username, holder_name, pan_enc, cvv, expiry, brand, credit_limit) "
                + "VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                next, owner, body.get("holderName"), CryptoUtil.encryptPan(body.get("pan")), body.get("cvv"),
                body.get("expiry"), body.getOrDefault("brand", "UNKNOWN"), new BigDecimal("1000.00"));
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("id", next);
        return out;
    }

    @PostMapping("/authorize")
    public Map<String, Object> authorize(@RequestHeader(value = "Authorization", required = false) String auth,
            @RequestBody Map<String, Object> body) {
        AuthController.requireUser(auth);
        int cardId = ((Number) body.get("cardId")).intValue();
        BigDecimal amount = new BigDecimal(String.valueOf(body.get("amount")));
        String merchant = String.valueOf(body.get("merchant"));

        List<Map<String, Object>> rows = jdbc.queryForList("SELECT pan_enc, credit_limit FROM cards WHERE id = ?",
                cardId);
        if (rows.isEmpty()) {
            throw new ResponseStatusException(HttpStatus.NOT_FOUND, "No such card");
        }
        String pan = CryptoUtil.decryptPan((String) rows.get(0).get("PAN_ENC"));
        BigDecimal limit = (BigDecimal) rows.get(0).get("CREDIT_LIMIT");
        boolean approved = amount.compareTo(limit) <= 0;
        // WEAKNESS W07: PAN logged in clear
        LOG.info("Authorization request card={} amount={} merchant={} approved={}", pan, amount, merchant, approved);

        String code = CryptoUtil.authCode();
        Integer next = jdbc.queryForObject("SELECT COALESCE(MAX(id), 0) + 1 FROM authorizations", Integer.class);
        jdbc.update("INSERT INTO authorizations (id, card_id, amount, merchant, auth_code, status) "
                + "VALUES (?, ?, ?, ?, ?, ?)",
                next, cardId, amount, merchant, code, approved ? "APPROVED" : "DECLINED");

        Map<String, Object> out = new LinkedHashMap<>();
        out.put("authorizationId", next);
        out.put("status", approved ? "APPROVED" : "DECLINED");
        out.put("authCode", approved ? code : null);
        return out;
    }
}
