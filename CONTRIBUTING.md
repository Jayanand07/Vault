# Contributing to Vault

Thank you for contributing to **Vault**. All changes must target `main` via a pull request and pass every required check before merging.

## Branch Naming

Create focused feature or fix branches directly off up-to-date `main` (never push directly to `main`):

- `phase<N>-<topic>` — major roadmap phases (e.g., `phase1-s3`, `phase2-chunking`)
- `fix/<short-description>` — targeted bug fixes (e.g., `fix/gc-orphan-cleanup`)
- `chore/<short-description>` or `docs/<short-description>` — tooling, templates, and documentation

Keep commits clean and single-purpose, with tests following a **fail-before / pass-after** discipline.

## Building & Running Tests

### Unit, MVC, and Mandatory PostgreSQL 15 Suites

```bash
# Run unit, MVC, and H2 integration suites (skips Docker PG15 tests if Docker is unavailable locally)
mvn -B test

# Enforce real PostgreSQL 15 integration & Flyway schema migration tests (required in CI)
mvn -B test -Dvault.postgres-it.required=true
```

### Real-Infrastructure Smoke, Chaos, Soak & S3 Compatibility

Before running Docker Compose scripts, populate runtime secrets (never commit `.env` or `secrets/db_password.txt`):

```bash
cp secrets/db_password.txt.example secrets/db_password.txt
cp .env.example .env
# Replace placeholders with strong random hex values (e.g., openssl rand -hex 32)
```

Then build the node package and run any harness:

```bash
mvn -B package -DskipTests

# 3-node Compose smoke test (PUT, idempotency, GET, /inspect, bit-rot repair, DELETE -> 404)
bash scripts/smoke_compose.sh

# Leader-kill chaos test (kills leader mid-PUT, verifies recovery & idempotent retry)
python3 scripts/chaos_compose_leader_kill.py

# Random-node soak + chaos test (30-min full run; 300s in CI)
python3 scripts/soak_compose.py --duration-seconds 1800 --kill-interval-seconds 60

# End-to-end S3 compatibility (unmodified boto3 + aws-cli against 3-node Compose)
python3 scripts/verify_s3_compat.py

# 1 GiB multi-chunk streaming, bounded heap, Range, and bit-rot repair
python3 scripts/verify_chunking_compose.py
```

## Security & Secrets Hygiene in Tests

- **No hardcoded secrets or scanner-triggering patterns in tests or fixtures.** Always generate test keys, HMAC secrets, S3 master keys, and API keys dynamically at runtime (e.g., via `TestEphemeralCredentials`, `UUID.randomUUID()`, or `SecureRandom`).
- If you must test against canonical public documentation test vectors (such as AWS SigV4 sample keys), assemble those strings dynamically at runtime (`String.join(...)`) instead of committing raw `AKIA...` / `key-<32-hex>` literals that secret scanners flag.
- Never commit `.env`, `secrets/db_password.txt`, private keys, or real tokens.

## Required PR Checks & Documentation

Every PR against `main` must pass:

1. **`Vault CI` (`build-and-test`)**: Unit/MVC/mandatory PG15 suites, fail-closed `smoke_compose.sh` secret check, 3-node Compose smoke, leader-kill chaos, 5-minute random-node soak, `verify_s3_compat.py` (`boto3` + `aws-cli`), and `verify_chunking_compose.py` (1 GiB streaming + heap bound).
2. **`GitGuardian Security Checks`**: Zero uncovered secrets across all PR commits.

Update affected docs (`docs/API_REFERENCE.md`, `docs/REPLICATION_PROTOCOL.md`, `docs/FAILURE_RECOVERY.md`, `docs/PROJECT_STATUS.md`, `README.md`) **only after CI is green**, then verify the final commit passes CI before requesting merge.
