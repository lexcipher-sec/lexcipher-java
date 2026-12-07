# Spring Boot 3 Integration & Profiling Suite

End-to-end SRE test harness running a minimal Spring Boot 3 application (`spring-boot-starter-web` only) inside `eclipse-temurin:21-jre` under `lexcipher-agent.jar`, with a real `AF_UNIX` `SOCK_DGRAM` listener at `/run/lexcipher/audit.sock` and an offline local TLS peer (`MockTlsPeer.java`).

## Endpoints

| Endpoint | What it exercises |
|---|---|
| `GET /health` | Readiness probe (no crypto; stays `200` even in fail-closed mode) |
| `GET /compliant` | `SHA-384` + `AES-256-GCM` (`200` in `strict` and `audit`; refused in fail-closed) |
| `GET /rsa3072` | `RSA-3072` keygen (`200` in `strict` and `audit`; refused in fail-closed) |
| `GET /md5` | `MD5` digest (denied in `strict`, audited in `audit`, exercises Java-side audit dedup) |
| `GET /rsa2048` | `RSA-2048` keygen (auto-upgraded to `3072` when `rsa.upgrade=true`, denied when `false`, `2048` in `audit`) |
| `GET /pbkdf2-weak` | `PBKDF2WithHmacSHA256` with 100 iterations (denied in `strict`, audited in `audit`) |
| `GET /https-outbound?case=…` | `tls13-ok` (SHA-384 chain), `sha256-chain` (`x509.chain_signature`), and `dhe` (TLS 1.2 DHE Layer 1 + post-handshake `java-tls` audit) |

## Usage

```bash
# CI mode (~70s, zero external network / zero extra images):
# Runs audit, strict (upgrade on/off), wrongkey fail-closed, and 10s/20-thread HttpHammer
# asserting deterministic invariants only (0 errors, no FD leak, <= 3 audit msgs on /md5).
tests/springboot/run.sh --ci

# Functional assertions only (~40s):
tests/springboot/run.sh --skip-load

# Full local benchmark (functional + 30s / 50-conn wrk comparison):
tests/springboot/run.sh --load

# Manual developer NMT + JFR profiling (60s fixed-heap -Xms256m -Xmx256m):
# Produces VM.native_memory summary.diff + JFR CPU/Allocation/GC JSON in target/it-springboot/profile/.
tests/springboot/profile.sh
```

If `mvn` or `javac` is not installed on the host, `run.sh` automatically falls back to `maven:3.9-eclipse-temurin-21` reusing `~/.m2`.
