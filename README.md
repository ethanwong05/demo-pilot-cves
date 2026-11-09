# demo-pilot-cves (card-vault)

Deliberately vulnerable Spring Boot 2.5.0 / Java 8 demo target for IBM Concert Protect and Bob remediation demos.
Card storage and authorization with synthetic data only (public test card numbers). Localhost only. Do not deploy.

See [`HANDOFF_NOTES.md`](HANDOFF_NOTES.md) for project context and [`WEAKNESSES.md`](WEAKNESSES.md) for the seeded weakness catalog.

## Build and run

```bash
~/Downloads/apache-maven-3.9.16/bin/mvn package
java -jar target/card-vault-1.0.0.jar          # API 8080, actuator 8081, H2 in memory
# if 8080 is busy:
java -jar target/card-vault-1.0.0.jar --server.port=18080 --management.server.port=18081
```

With Docker (Postgres 5432, Redis 6379, debug 5005): `docker compose up --build`.

## Demo users (synthetic)

| User | Password | Role |
|------|----------|------|
| admin | `admin123!` | ADMIN |
| alice | `alice2024` | USER |
| bob | `bob2024` | USER |

## Try it

```bash
B=localhost:8080
TOK=$(curl -s -X POST $B/api/login -H 'Content-Type: application/json' \
  -d '{"username":"alice","password":"alice2024"}' | sed 's/.*"token":"\([^"]*\)".*/\1/')

curl -s $B/api/cards/3 -H "Authorization: Bearer $TOK"                 # IDOR: Bob's card
curl -s "$B/api/cards/search?holder=Alice" -H "Authorization: Bearer $TOK"
curl -s -X POST $B/api/authorize -H "Authorization: Bearer $TOK" -H 'Content-Type: application/json' \
  -d '{"cardId":1,"amount":42.50,"merchant":"Demo Shop"}'
```

## Endpoints

`POST /api/login`, `GET /api/cards/search`, `GET /api/cards/{id}`, `POST /api/cards`, `POST /api/authorize`,
`GET /api/tools/{greet,export,ping,fetch,redirect}`, `POST /api/tools/{import-xml,restore}`.

## Next (from the handoff plan)

Run `trivy fs .` for the dependency CVEs, then build the Concert upload folder (SBOMs, scan CSVs, transform script).
