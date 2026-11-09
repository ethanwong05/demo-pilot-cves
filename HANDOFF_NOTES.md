# demo-pilot-cves: handoff notes

Purpose: a deliberately vulnerable Spring Boot demo target (card storage and authorization, synthetic data only) for IBM Concert Protect and Bob remediation demos. Localhost only. Not connected to any remote.

## Findings from research (so far)

### Reference data conventions (`data/AA-tigerteam-data/`)
Each app folder holds:
- `<app>_application_sbom.json`: ConcertDef 2.0.0 application SBOM (application > component > image).
- `<app>_deploy_sbom_generated.json`: ConcertDef 2.0.0 deploy SBOM (cluster > namespace > deployment > image with `uri`).
- `<app>_image_scan.csv`: columns `CVE,Image,Package,Package Version,Package Path,severity,Score,hasFix,Fixed Version,Description,Tag,Digest`.
- `<app>_code_scan.csv`: columns `CVE,Repository URL,Repository Name,Package,Package Version,Package Path,severity,Score,hasFix,Fixed Version,Description,Commit,Branch`.
- A `transform_*.py` script that regenerates the files.
- Concert severity vocabulary: `critical, important, high, moderate, low` (Medium maps to `moderate`).
- Templates to copy: `legacy_ticketing_deploy_scan/legacy_ticketing_deploy_sbom_TEMPLATE.json`, `vuln_scan/custom_concert_image_scan/image_scan_concert_TEMPLATE.csv`.

### Environment
- Trivy 0.76.2 is installed, with a cached vulnerability DB (updated 2026-10-29). Syft is installed. Docker is not installed.
- Java: only JDK 8 is installed, so use Spring Boot 2.x. Maven 3.9.16 is at `~/Downloads/apache-maven-3.9.16`.
- Maven Central is reachable.
- IBM docs pages return HTTP 403 to scripted fetches, so the "supported scan formats" page could not be read directly. Open it in a browser and confirm the Trivy JSON requirements before the upload.
- IBM sample Application SBOM spec: `IBM/Concert` repo, `concert-concertdef-samples/spec-versions/2.0.0/application-sbom-spec-version-2.0.0.json`.
- An earlier Struts-based `credit-app` exists in `data/attempt1/concert-bob-remediate/app/credit-app` and could be reused for ideas.

## Plan
1. Scaffold the Spring Boot 2.x Maven project with pinned older dependencies.
2. Implement the card vault app (synthetic cards on test BINs) with 15 code-level weaknesses a SAST scanner would flag: SQL injection, hardcoded secrets, weak crypto, IDOR, and similar.
3. Add the Dockerfile and docker-compose (localhost bindings): 8080 API, 8081 actuator, 5005 debug, 6379 Redis, 5432 Postgres.
4. Build, then run the real `trivy fs` scan on the project and use real findings for the 35 dependency CVEs.
5. Write the 15 code-weakness rows by hand, with CWE references, plus a 50-row master CSV.
6. Create the Concert upload folder: application SBOM, deploy SBOM, image scan CSV, code scan CSV, Trivy JSON, and a transform script.
7. Run `git init` with no remote.
