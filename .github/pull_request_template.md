## What Changed

<!-- Summarize the behavior changes, migrations, and architectural impact concisely. -->

- 

## Tests Added (Fail-Before / Pass-After)

<!-- List the new or updated tests, how they failed before the fix, and the exact verification commands/results after the final edit. -->

- [ ] New regression/integration test(s) verified to **fail before** the implementation and **pass after**
- [ ] `mvn -B test -Dvault.postgres-it.required=true`
- [ ] Compose smoke / chaos / soak / S3 compatibility (as applicable)

## CI Links

- `Vault CI`: <!-- paste green run URL -->
- `GitGuardian Security Checks`: <!-- confirm "No secrets detected" -->

## Docs Updated

<!-- Mark updated after CI passes green. Check all that apply. -->

- [ ] `docs/API_REFERENCE.md`
- [ ] `docs/REPLICATION_PROTOCOL.md`
- [ ] `docs/FAILURE_RECOVERY.md`
- [ ] `docs/PROJECT_STATUS.md`
- [ ] `README.md`
- [ ] No documentation changes required
