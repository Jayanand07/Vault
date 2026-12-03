# Security Threats and Mitigations for Vault

## Purpose

Vault stores object metadata in PostgreSQL and file contents on storage nodes. Metadata includes information such as object versions, SHA-256 checksums, and replica locations. PostgreSQL also coordinates leader leases.

This document describes security risks to consider and safeguards that could reduce them. **The safeguards below are recommendations, not claims that these features are currently implemented in Vault.** Check the code and deployment configuration before describing any safeguard as implemented.

## The metadata trust problem

A checksum can detect when file contents differ from the checksum recorded in metadata. However, if an attacker can change both the file and its checksum in PostgreSQL, a checksum comparison alone may not reveal the change.

A similar concern applies to metadata such as object versions and replica locations. If an attacker can alter the database, Vault needs a way to distinguish trusted metadata from metadata that has been tampered with.

This is a trust-boundary problem: the database is valuable operational state, but it should not be the only source used to decide whether that same state is trustworthy.

## Threats to consider

### Compromised application credentials

An attacker who obtains an application credential or API key may use the permissions associated with it to access or modify Vault data. The extent of the impact depends on how narrowly those credentials are scoped and what activity is logged.

### Database access or SQL injection

A vulnerable application endpoint or over-permissioned database account could allow an attacker to read or change metadata. Parameterized SQL, restricted database roles, and monitoring help reduce this risk.

### Compromised PostgreSQL host or administrator account

An attacker with database-level privileges may change object metadata, checksums, replica records, or leader-election state. PostgreSQL replication can help with availability, but changes to the primary are generally replicated too. Replication alone is not a historical or tamper-resistant backup.

### Compromised storage node

An attacker or hardware failure may change, delete, or corrupt file contents on a storage node. Replicas can improve availability, but a bad change may spread through replication. Integrity checks and independent recovery copies address different parts of this risk.

### Ransomware or destructive operator error

An attacker or accidental command may delete or encrypt both live data and backups if they share the same credentials or administrative boundary. Recovery depends on retaining usable copies outside that boundary and testing that they can be restored.

## Lessons from real incidents

### TalkTalk (2015)

The UK Information Commissioner’s Office reported that attackers exploited SQL injection vulnerabilities in webpages operated by TalkTalk, reaching a database containing customer information. The ICO also found that earlier SQL injection attacks had not prompted action, in part because the webpages were not adequately monitored. This illustrates why secure query handling should be paired with monitoring and timely response. [ICO: TalkTalk cyber attack investigation](https://ico.org.uk/about-the-ico/media-centre/talktalk-cyber-attack-how-the-ico-investigation-unfolded/)

### MOVEit Transfer (2023)

CISA and the FBI reported that the CL0P group exploited a SQL injection zero-day vulnerability in MOVEit Transfer (CVE-2023-34362) to access the application and deploy a web shell. The incident shows how a flaw in a public-facing application can put data at risk even when the underlying database is not directly exposed to the internet. [CISA and FBI advisory](https://www.cisa.gov/news-events/cybersecurity-advisories/aa23-158a)

These incidents are examples of general risks. They do not establish that Vault has the same vulnerabilities.

## Recommended safeguards

### 1. Restrict database access

- Keep PostgreSQL on a private network and allow connections only from required Vault services and administrators.
- Use separate database roles for application access, migrations, backups, and administration.
- Grant the application only the permissions it needs; avoid using a database superuser for routine application connections.
- Store credentials in a secret manager or protected deployment secret, rotate them when exposure is suspected, and avoid committing real credentials to source control.
- Use parameterized queries and validate input at application boundaries.
- Encrypt database connections when traffic crosses a network boundary.

### 2. Protect metadata integrity independently

Consider authenticating selected metadata with an HMAC or digital signature. A service could sign a canonical representation of fields such as the object ID, version, content checksum, size, and relevant storage information. On read, Vault would recompute the authentication value and compare it before trusting the metadata.

For this protection to help against a database administrator compromise, the signing key must be kept outside PostgreSQL and outside the same access boundary as ordinary database credentials. A managed key service or tightly controlled secret store is preferable to a key stored in a database row or checked into the repository.

A signature does not replace access controls, backups, or audit logs. Key rotation and recovery procedures also need to be designed so that old records can still be verified where required.

### 3. Back up PostgreSQL for recovery

A PostgreSQL recovery plan can combine periodic base backups with continuous archiving of write-ahead log (WAL) files. This supports point-in-time recovery to a time before accidental deletion or malicious database changes, provided the required backup and WAL history is available. See the [PostgreSQL continuous archiving and point-in-time recovery documentation](https://www.postgresql.org/docs/15/continuous-archiving.html).

Keep backup copies in a separate security boundary from the live database. Where possible, make them immutable or otherwise protected from deletion by the same account that operates the database. Encrypt backups, restrict who can restore them, and document how to recover both database state and the corresponding object data.

A standby database can reduce downtime after a host failure, but it is not a substitute for historical backups: unwanted changes can be copied to the standby as they happen.

### 4. Protect object data and recovery copies

- Keep independent copies of critical object data according to the project’s recovery requirements.
- Separate backup credentials from normal storage-node credentials.
- Monitor replication failures and integrity-check results.
- Define how recovered metadata will be matched to object versions and replicas.
- Test recovery using both database backups and object-data copies; a database backup alone may reference data that is no longer available.

### 5. Audit and monitor sensitive operations

Record important actions such as authentication failures, metadata changes, administrative access, backup creation, restore operations, and changes to signing-key configuration. Protect audit records from modification by the same accounts that can alter the database.

Alert on unusual changes, repeated authorization failures, missing backup runs, and failed integrity checks. Monitoring is useful only when alerts have an owner and a response procedure.

## Suggested recovery outline

If database compromise or unauthorized metadata changes are suspected:

1. Restrict affected credentials and isolate compromised hosts as appropriate.
2. Preserve available logs, backup records, and affected database state for investigation.
3. Identify a known-good recovery point and restore PostgreSQL into a controlled environment.
4. Restore or verify the corresponding object data and compare object checksums and versions.
5. If independent metadata authentication is implemented, verify records using the protected key service.
6. Rotate exposed credentials and keys, review the access path, and restore service only after validation.
7. Record the incident, recovery point, data checks, and follow-up actions.

The exact steps depend on Vault’s deployment and should be documented and rehearsed before an incident.

## Implementation status

This document describes risks and design recommendations. Before claiming that any control is present in Vault, confirm it in the source code, deployment configuration, and operational procedures. In particular, verify whether the project currently has:

- independent metadata signing or authentication;
- automated PostgreSQL backups and WAL archiving;
- immutable or separately controlled backup storage;
- tested point-in-time restore procedures;
- protected audit logging and alerting.

## References

- [ICO: TalkTalk cyber attack investigation](https://ico.org.uk/about-the-ico/media-centre/talktalk-cyber-attack-how-the-ico-investigation-unfolded/)
- [CISA and FBI: CL0P ransomware group exploits MOVEit vulnerability](https://www.cisa.gov/news-events/cybersecurity-advisories/aa23-158a)
- [PostgreSQL 15: Continuous archiving and point-in-time recovery](https://www.postgresql.org/docs/15/continuous-archiving.html)
