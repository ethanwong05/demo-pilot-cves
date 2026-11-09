# Seeded weakness catalog

Every item below is intentional. Source of truth for the code scan CSV (plan step 5).

| ID | CWE | Weakness | Location |
|----|-----|----------|----------|
| W01 | CWE-89 | SQL injection (card search by holder) | `CardController.search` |
| W02 | CWE-798 | Hardcoded secrets (DES key, token secret, admin password, sample cloud keys, datasource password) | `AppSecrets`, `application.properties`, `docker-compose.yml` |
| W03 | CWE-327/328 | MD5 for password hashing and token signing | `CryptoUtil.md5`, `AuthController.tokenFor` |
| W04 | CWE-327 | Single DES in ECB mode with hardcoded key for card numbers | `CryptoUtil.encryptPan` |
| W05 | CWE-330/338 | Predictable authorization codes from `java.util.Random` | `CryptoUtil.authCode` |
| W06 | CWE-639 | IDOR, any user reads any card | `CardController.get` |
| W07 | CWE-532/312 | PAN and CVV logged; CVV stored in the database | `CardController.create`, `CardController.authorize` |
| W08 | CWE-117 | Untrusted input logged through Log4j 2.14.1 (Log4Shell, CVE-2021-44228) | `AuthController.login` |
| W09 | CWE-79 | Reflected XSS | `ToolsController.greet` |
| W10 | CWE-22 | Path traversal | `ToolsController.export` |
| W11 | CWE-78 | OS command injection | `ToolsController.ping` |
| W12 | CWE-611 | XXE | `ToolsController.importXml` |
| W13 | CWE-502 | Unsafe deserialization (commons-collections 3.2.1 on classpath) | `ToolsController.restore` |
| W14 | CWE-918 | SSRF | `ToolsController.fetch` |
| W15 | CWE-601 | Open redirect | `ToolsController.redirect` |
| W16 | CVE-2022-42889 | Text4Shell, commons-text 1.9 interpolation of user input | `ToolsController.greet` |
| W17 | CWE-200/209/306 | Unauthenticated actuator and H2 console, stack traces in errors | `application.properties` |
| W18 | CWE-250/489 | Container runs as root with JDWP debug port open | `Dockerfile` |

Not code-level (SCA): old Spring Boot 2.5.0, Jackson 2.9.10, SnakeYAML 1.26, Tomcat 9.0.41, PostgreSQL JDBC 42.2.5, H2 1.4.200, Log4j 2.14.1, commons-text 1.9, commons-collections 3.2.1.
