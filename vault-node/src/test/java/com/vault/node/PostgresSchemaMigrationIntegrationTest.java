package com.vault.node;

import jakarta.persistence.EntityManager;
import jakarta.persistence.EntityManagerFactory;
import org.flywaydb.core.Flyway;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.EnabledIf;
import org.springframework.orm.jpa.LocalContainerEntityManagerFactoryBean;
import org.springframework.orm.jpa.vendor.HibernateJpaVendorAdapter;

import javax.sql.DataSource;
import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.Statement;
import java.util.Map;
import java.util.UUID;

import static org.junit.jupiter.api.Assertions.*;

/**
 * Regression & acceptance gate tests for P0-01 (Batch A):
 * - Confirms V1..V6 schema fails Hibernate ddl-auto=validate on CHAR(64) checksum columns
 * - Verifies V7 normalizes objects.checksum_sha256 and replicas.checksum_sha256 to VARCHAR(64)
 * - Verifies V1..V6 -> V7 upgrade preserves 64-hex digests and unpadded 'TOMBSTONE' markers
 * - Verifies fresh V1..V7 migration passes Hibernate ddl-auto=validate across all entities
 */
@EnabledIf("com.vault.node.PostgresTestTarget#shouldExecute")
class PostgresSchemaMigrationIntegrationTest {

    private static PostgresTestTarget postgres;

    @BeforeAll
    static void startPostgres() {
        postgres = PostgresTestTarget.startOrFailIfRequired("vault_migration_base");
    }

    @AfterAll
    static void stopPostgres() {
        if (postgres != null) {
            postgres.close();
        }
    }

    @Test
    void preV7SchemaFailsHibernateValidationConfirmingChecksumTypeMismatch() throws Exception {
        postgres.withFreshDatabase("pre_v7", ds -> {
            Flyway.configure()
                    .dataSource(ds)
                    .locations("classpath:db/migration")
                    .target("6")
                    .load()
                    .migrate();

            assertEquals("character", columnDataType(ds, "objects", "checksum_sha256"));
            assertEquals("character", columnDataType(ds, "replicas", "checksum_sha256"));

            Throwable err = assertThrows(Throwable.class,
                    () -> validateHibernateEntities(ds, PreV7ChecksumProbe.class),
                    "V1..V6 CHAR(64) checksum columns must fail Hibernate ddl-auto=validate");
            String msg = flattenMessages(err).toLowerCase();
            assertTrue(msg.contains("checksum_sha256") && msg.contains("bpchar"),
                    "Expected bpchar/checksum_sha256 validation failure, got: " + msg);
        });
    }

    /**
     * Minimal projection of {@code objects} matching V1..V6 columns so Hibernate validates
     * {@code checksum_sha256} (VARCHAR(64) vs CHAR(64)/bpchar) directly instead of failing
     * early on alphabetically earlier columns added by later migrations (e.g. {@code change_seq}).
     */
    @jakarta.persistence.Entity
    @jakarta.persistence.Table(name = "objects")
    @jakarta.persistence.IdClass(com.vault.node.model.ObjectMetaId.class)
    static class PreV7ChecksumProbe {
        @jakarta.persistence.Id
        @jakarta.persistence.Column(name = "object_id")
        String objectId;

        @jakarta.persistence.Id
        Long version;

        @jakarta.persistence.Column(name = "checksum_sha256", nullable = false, length = 64)
        String checksumSha256;

        PreV7ChecksumProbe() {}
    }

    @Test
    void upgradeFromV6ToV7PreservesDataAndTombstoneMarkersAndPassesHibernateValidation() throws Exception {
        String digest = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
        UUID nodeId = UUID.fromString("11111111-1111-1111-1111-111111111111");

        postgres.withFreshDatabase("upgrade_v7", ds -> {
            // 1. Migrate only to V6 (the previous production/CI baseline)
            Flyway.configure()
                    .dataSource(ds)
                    .locations("classpath:db/migration")
                    .target("6")
                    .load()
                    .migrate();

            // 2. Seed pre-V7 rows including an ACTIVE SHA-256 object and a literal TOMBSTONE marker
            try (Connection conn = ds.getConnection(); Statement stmt = conn.createStatement()) {
                stmt.execute("INSERT INTO nodes (node_id, address, status) VALUES ('" + nodeId + "', '127.0.0.1:8081', 'UP')");
                stmt.execute("INSERT INTO nodes (node_id, address, status) VALUES ('22222222-2222-2222-2222-222222222222', '127.0.0.1:8082', 'DEGRADED')");
                stmt.execute("INSERT INTO objects (object_id, version, size_bytes, checksum_sha256, durability_tier, term, status) " +
                        "VALUES ('docs/report.pdf', 1, 1024, '" + digest + "', 'STANDARD', 1, 'ACTIVE')");
                stmt.execute("INSERT INTO replicas (object_id, version, node_id, checksum_sha256, status) " +
                        "VALUES ('docs/report.pdf', 1, '" + nodeId + "', '" + digest + "', 'HEALTHY')");
                stmt.execute("INSERT INTO objects (object_id, version, size_bytes, checksum_sha256, durability_tier, term, status) " +
                        "VALUES ('docs/deleted.txt', 2, 0, 'TOMBSTONE', 'STANDARD', 1, 'TOMBSTONED')");
                stmt.execute("INSERT INTO replicas (object_id, version, node_id, checksum_sha256, status) " +
                        "VALUES ('docs/deleted.txt', 2, '" + nodeId + "', 'TOMBSTONE', 'HEALTHY')");
                stmt.execute("INSERT INTO idempotency_keys (key, status, response_code, response_payload) " +
                        "VALUES ('upgrade-idem-1', 'DONE', 201, '{\"status\":\"ok\"}'::jsonb)");
            }

            // 3. Upgrade cleanly through V7 without altering V2/V3
            Flyway.configure()
                    .dataSource(ds)
                    .locations("classpath:db/migration")
                    .load()
                    .migrate();

            // 4. Verify PostgreSQL column metadata is now VARCHAR(64)
            assertEquals("character varying", columnDataType(ds, "objects", "checksum_sha256"));
            assertEquals(64, columnMaxLength(ds, "objects", "checksum_sha256"));
            assertEquals("character varying", columnDataType(ds, "replicas", "checksum_sha256"));
            assertEquals(64, columnMaxLength(ds, "replicas", "checksum_sha256"));

            // 5. Verify existing rows and exact TOMBSTONE string length (no CHAR(64) trailing padding)
            assertEquals(digest, queryChecksum(ds, "objects", "docs/report.pdf", 1));
            assertEquals(digest, queryChecksum(ds, "replicas", "docs/report.pdf", 1));
            String tombObj = queryChecksum(ds, "objects", "docs/deleted.txt", 2);
            String tombRep = queryChecksum(ds, "replicas", "docs/deleted.txt", 2);
            assertEquals("TOMBSTONE", tombObj);
            assertEquals(9, tombObj.length());
            assertEquals("TOMBSTONE", tombRep);
            assertEquals(9, tombRep.length());

            // 6. Verify Hibernate ddl-auto=validate passes for ALL entities on the upgraded schema
            EntityManagerFactory emf = validateHibernateEntities(ds);
            try {
                EntityManager em = emf.createEntityManager();
                Long activeCount = em.createQuery("SELECT COUNT(o) FROM ObjectMeta o", Long.class).getSingleResult();
                Long replicaCount = em.createQuery("SELECT COUNT(r) FROM Replica r", Long.class).getSingleResult();
                Long nodeCount = em.createQuery("SELECT COUNT(n) FROM Node n", Long.class).getSingleResult();
                assertEquals(2L, activeCount);
                assertEquals(2L, replicaCount);
                assertEquals(2L, nodeCount);
                em.close();
            } finally {
                emf.close();
            }
        });
    }

    @Test
    void freshDatabaseMigratesV1ThroughV7AndPassesHibernateValidation() throws Exception {
        postgres.withFreshDatabase("fresh_v9", ds -> {
            var result = Flyway.configure()
                    .dataSource(ds)
                    .locations("classpath:db/migration")
                    .load()
                    .migrate();
            assertTrue(result.migrationsExecuted >= 10, "Expected V1..V10 migrations on fresh Postgres database");
            assertEquals("character varying", columnDataType(ds, "idempotency_keys", "fingerprint"));
            assertEquals(64, columnMaxLength(ds, "idempotency_keys", "fingerprint"));
            assertEquals("character varying", columnDataType(ds, "idempotency_keys", "owner_token"));
            assertEquals("uuid", columnDataType(ds, "api_keys", "id"));
            assertEquals("ARRAY", columnDataType(ds, "api_keys", "scopes"));
            assertEquals("character varying", columnDataType(ds, "s3_credentials", "access_key_id"));
            assertEquals("bytea", columnDataType(ds, "s3_credentials", "secret_encrypted"));
            assertEquals("ARRAY", columnDataType(ds, "s3_credentials", "scopes"));
            assertEquals("character varying", columnDataType(ds, "objects", "etag"));
            assertEquals("character varying", columnDataType(ds, "s3_buckets", "name"));
            assertEquals("character varying", columnDataType(ds, "multipart_uploads", "upload_id"));
            assertEquals("integer", columnDataType(ds, "multipart_parts", "part_number"));

            EntityManagerFactory emf = validateHibernateEntities(ds);
            try {
                assertNotNull(emf.getMetamodel().entity(com.vault.node.model.ObjectMeta.class));
                assertNotNull(emf.getMetamodel().entity(com.vault.node.model.Replica.class));
                assertNotNull(emf.getMetamodel().entity(com.vault.node.model.Node.class));
                assertNotNull(emf.getMetamodel().entity(com.vault.node.model.ElectionState.class));
                assertNotNull(emf.getMetamodel().entity(com.vault.node.model.IdempotencyKey.class));
                assertNotNull(emf.getMetamodel().entity(com.vault.node.model.ApiKey.class));
                assertNotNull(emf.getMetamodel().entity(com.vault.node.model.S3Credential.class));
                assertNotNull(emf.getMetamodel().entity(com.vault.node.model.S3Bucket.class));
                assertNotNull(emf.getMetamodel().entity(com.vault.node.model.MultipartUpload.class));
                assertNotNull(emf.getMetamodel().entity(com.vault.node.model.MultipartPart.class));
                assertNotNull(emf.getMetamodel().entity(com.vault.node.model.ObjectChunk.class));
                assertNotNull(emf.getMetamodel().entity(com.vault.node.model.ObjectChunkReplica.class));
                assertNotNull(emf.getMetamodel().entity(com.vault.node.model.CredentialUsage.class));
                assertNotNull(emf.getMetamodel().entity(com.vault.node.model.AuditEvent.class));
                assertNotNull(emf.getMetamodel().entity(com.vault.node.model.Tenant.class));
                assertNotNull(emf.getMetamodel().entity(com.vault.node.model.ShareLink.class));
                assertNotNull(emf.getMetamodel().entity(com.vault.node.model.BucketLifecycleRule.class));
            } finally {
                emf.close();
            }
            assertEquals("text", columnDataType(ds, "objects", "custom_metadata"));
            assertEquals("bigint", columnDataType(ds, "objects", "change_seq"));
            assertEquals("boolean", columnDataType(ds, "objects", "legal_hold"));
            assertEquals("character varying", columnDataType(ds, "nodes", "pool_name"));
            assertEquals("integer", columnDataType(ds, "s3_buckets", "soft_delete_retention_days"));
            assertEquals("uuid", columnDataType(ds, "tenants", "id"));
            assertEquals("character varying", columnDataType(ds, "share_links", "token_hash"));
            assertEquals("uuid", columnDataType(ds, "bucket_lifecycle_rules", "id"));
        });
    }

    @Test
    void upgradeFromV8ToV9PreservesLegacyIdempotencyRows() throws Exception {
        postgres.withFreshDatabase("upgrade_v9", ds -> {
            // 1. Migrate strictly to V8
            Flyway.configure()
                    .dataSource(ds)
                    .locations("classpath:db/migration")
                    .target("8")
                    .load()
                    .migrate();

            // 2. Seed sample V8 idempotency_keys rows (DONE + IN_PROGRESS)
            try (Connection conn = ds.getConnection(); Statement stmt = conn.createStatement()) {
                stmt.execute("INSERT INTO idempotency_keys (key, status, response_code, response_payload) " +
                        "VALUES ('legacy-v8-done', 'DONE', 201, '{\"objectId\":\"legacy/a.txt\",\"version\":1}'::jsonb)");
                stmt.execute("INSERT INTO idempotency_keys (key, status) " +
                        "VALUES ('legacy-v8-inflight', 'IN_PROGRESS')");
            }

            // 3. Upgrade through V9 (followed by latest V10)
            var upgrade = Flyway.configure()
                    .dataSource(ds)
                    .locations("classpath:db/migration")
                    .target("9")
                    .load()
                    .migrate();
            assertEquals(1, upgrade.migrationsExecuted, "Expected exactly V9 migration to execute on V8 schema");
            var latest = Flyway.configure()
                    .dataSource(ds)
                    .locations("classpath:db/migration")
                    .load()
                    .migrate();
            assertTrue(latest.migrationsExecuted >= 1, "Expected V10 migration to execute cleanly after V9");

            // 4. Assert legacy rows survived intact and Hibernate entity validation passes
            try (Connection conn = ds.getConnection(); Statement stmt = conn.createStatement();
                 ResultSet rs = stmt.executeQuery(
                         "SELECT key, status, response_code, fingerprint, owner_token, lease_expires_at FROM idempotency_keys ORDER BY key")) {
                assertTrue(rs.next());
                assertEquals("legacy-v8-done", rs.getString("key"));
                assertEquals("DONE", rs.getString("status"));
                assertEquals(201, rs.getInt("response_code"));
                assertNull(rs.getString("fingerprint"));
                assertNull(rs.getString("owner_token"));
                assertNull(rs.getTimestamp("lease_expires_at"));

                assertTrue(rs.next());
                assertEquals("legacy-v8-inflight", rs.getString("key"));
                assertEquals("IN_PROGRESS", rs.getString("status"));
                assertFalse(rs.next());
            }

            EntityManagerFactory emf = validateHibernateEntities(ds);
            try {
                EntityManager em = emf.createEntityManager();
                assertEquals(2L, em.createQuery("SELECT COUNT(k) FROM IdempotencyKey k", Long.class).getSingleResult());
                em.close();
            } finally {
                emf.close();
            }
        });
    }

    @Test
    void upgradeFromV13ToV14AddsChunkTablesPreservesLegacyObjectsAndPassesHibernateValidation() throws Exception {
        String digest = "abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789";
        UUID nodeId = UUID.fromString("33333333-3333-3333-3333-333333333333");

        postgres.withFreshDatabase("upgrade_v14", ds -> {
            Flyway.configure()
                    .dataSource(ds)
                    .locations("classpath:db/migration")
                    .target("13")
                    .load()
                    .migrate();

            try (Connection conn = ds.getConnection(); Statement stmt = conn.createStatement()) {
                stmt.execute("INSERT INTO nodes (node_id, address, status) VALUES ('" + nodeId + "', '127.0.0.1:8081', 'UP')");
                stmt.execute("INSERT INTO objects (object_id, version, size_bytes, checksum_sha256, durability_tier, term, status) " +
                        "VALUES ('legacy/pre-v14.bin', 1, 512, '" + digest + "', 'STANDARD', 1, 'ACTIVE')");
                stmt.execute("INSERT INTO replicas (object_id, version, node_id, checksum_sha256, status) " +
                        "VALUES ('legacy/pre-v14.bin', 1, '" + nodeId + "', '" + digest + "', 'HEALTHY')");
            }

            Flyway.configure()
                    .dataSource(ds)
                    .locations("classpath:db/migration")
                    .load()
                    .migrate();

            try (Connection conn = ds.getConnection();
                 PreparedStatement ps = conn.prepareStatement(
                         "SELECT size_bytes, chunk_size, chunk_count FROM objects WHERE object_id = 'legacy/pre-v14.bin' AND version = 1");
                 ResultSet rs = ps.executeQuery()) {
                assertTrue(rs.next());
                assertEquals(512L, rs.getLong("size_bytes"));
                assertNull(rs.getObject("chunk_size"));
                assertNull(rs.getObject("chunk_count"));
            }

            EntityManagerFactory emf = validateHibernateEntities(ds);
            try {
                EntityManager em = emf.createEntityManager();
                assertEquals(1L, em.createQuery("SELECT COUNT(m) FROM ObjectMeta m WHERE m.objectId = 'legacy/pre-v14.bin'", Long.class).getSingleResult());
                assertEquals(0L, em.createQuery("SELECT COUNT(c) FROM ObjectChunk c", Long.class).getSingleResult());
                em.close();
            } finally {
                emf.close();
            }
        });
    }

    @Test
    void upgradeFromV14ToV15AddsCredentialQuotaTablePreservesLegacyObjectsAndPassesHibernateValidation() throws Exception {
        String digest = "1111111111111111111111111111111111111111111111111111111111111111";

        postgres.withFreshDatabase("upgrade_v15", ds -> {
            Flyway.configure()
                    .dataSource(ds)
                    .locations("classpath:db/migration")
                    .target("14")
                    .load()
                    .migrate();

            try (Connection conn = ds.getConnection(); Statement stmt = conn.createStatement()) {
                stmt.execute("INSERT INTO objects (object_id, version, size_bytes, checksum_sha256, durability_tier, term, status) " +
                        "VALUES ('legacy/pre-v15.bin', 1, 1024, '" + digest + "', 'STANDARD', 1, 'ACTIVE')");
            }

            Flyway.configure()
                    .dataSource(ds)
                    .locations("classpath:db/migration")
                    .load()
                    .migrate();

            assertEquals("character varying", columnDataType(ds, "credential_usage", "credential_id"));
            assertEquals("bigint", columnDataType(ds, "credential_usage", "used_bytes"));
            assertEquals("bigint", columnDataType(ds, "credential_usage", "reserved_bytes"));
            assertEquals("bigint", columnDataType(ds, "objects", "quota_reserved_bytes"));

            try (Connection conn = ds.getConnection();
                 PreparedStatement ps = conn.prepareStatement(
                         "SELECT owner_credential_id, quota_reserved_bytes FROM objects WHERE object_id = 'legacy/pre-v15.bin' AND version = 1");
                 ResultSet rs = ps.executeQuery()) {
                assertTrue(rs.next());
                assertNull(rs.getString("owner_credential_id"));
                assertEquals(0L, rs.getLong("quota_reserved_bytes"));
            }

            EntityManagerFactory emf = validateHibernateEntities(ds);
            try {
                EntityManager em = emf.createEntityManager();
                assertEquals(1L, em.createQuery("SELECT COUNT(m) FROM ObjectMeta m WHERE m.objectId = 'legacy/pre-v15.bin'", Long.class).getSingleResult());
                assertEquals(0L, em.createQuery("SELECT COUNT(u) FROM CredentialUsage u", Long.class).getSingleResult());
                em.close();
            } finally {
                emf.close();
            }

            // V16 checks: chunk_indices upgraded to TEXT and operational indexes created
            assertEquals("text", columnDataType(ds, "multipart_parts", "chunk_indices"));
            try (Connection conn = ds.getConnection();
                 PreparedStatement ps = conn.prepareStatement(
                         "SELECT indexname FROM pg_indexes WHERE schemaname = 'public' AND indexname = ANY (?)")) {
                String[] expectedIndexes = {
                        "idx_objects_active_created_at",
                        "idx_objects_pending_created_at",
                        "idx_objects_object_id_pattern",
                        "idx_objects_hmac_key_id",
                        "idx_replicas_node_obj_ver",
                        "idx_replicas_non_healthy",
                        "idx_multipart_uploads_obj_status"
                };
                ps.setArray(1, conn.createArrayOf("text", expectedIndexes));
                java.util.Set<String> found = new java.util.HashSet<>();
                try (ResultSet rs = ps.executeQuery()) {
                    while (rs.next()) {
                        found.add(rs.getString(1));
                    }
                }
                for (String idx : expectedIndexes) {
                    assertTrue(found.contains(idx), "Missing V16 index: " + idx);
                }
            }
        });
    }

    private static EntityManagerFactory validateHibernateEntities(DataSource ds, Class<?>... explicitEntities) {
        LocalContainerEntityManagerFactoryBean factoryBean = new LocalContainerEntityManagerFactoryBean();
        factoryBean.setDataSource(ds);
        if (explicitEntities != null && explicitEntities.length > 0) {
            java.util.List<String> names = java.util.Arrays.stream(explicitEntities).map(Class::getName).toList();
            factoryBean.setManagedTypes(org.springframework.orm.jpa.persistenceunit.PersistenceManagedTypes.of(names, java.util.List.of()));
        } else {
            factoryBean.setPackagesToScan("com.vault.node.model");
        }
        factoryBean.setJpaVendorAdapter(new HibernateJpaVendorAdapter());
        factoryBean.setJpaPropertyMap(Map.of(
                "hibernate.hbm2ddl.auto", "validate",
                "hibernate.dialect", "org.hibernate.dialect.PostgreSQLDialect",
                "hibernate.physical_naming_strategy", "org.hibernate.boot.model.naming.CamelCaseToUnderscoresNamingStrategy",
                "hibernate.implicit_naming_strategy", "org.springframework.boot.orm.jpa.hibernate.SpringImplicitNamingStrategy"
        ));
        factoryBean.afterPropertiesSet();
        return factoryBean.getObject();
    }

    private static String columnDataType(DataSource ds, String table, String column) throws Exception {
        try (Connection conn = ds.getConnection();
             PreparedStatement ps = conn.prepareStatement(
                     "SELECT data_type FROM information_schema.columns WHERE table_schema = 'public' AND table_name = ? AND column_name = ?")) {
            ps.setString(1, table);
            ps.setString(2, column);
            try (ResultSet rs = ps.executeQuery()) {
                assertTrue(rs.next(), "Missing column " + table + "." + column);
                return rs.getString(1);
            }
        }
    }

    private static int columnMaxLength(DataSource ds, String table, String column) throws Exception {
        try (Connection conn = ds.getConnection();
             PreparedStatement ps = conn.prepareStatement(
                     "SELECT character_maximum_length FROM information_schema.columns WHERE table_schema = 'public' AND table_name = ? AND column_name = ?")) {
            ps.setString(1, table);
            ps.setString(2, column);
            try (ResultSet rs = ps.executeQuery()) {
                assertTrue(rs.next(), "Missing column length for " + table + "." + column);
                return rs.getInt(1);
            }
        }
    }

    private static String queryChecksum(DataSource ds, String table, String objectId, long version) throws Exception {
        try (Connection conn = ds.getConnection();
             PreparedStatement ps = conn.prepareStatement(
                     "SELECT checksum_sha256 FROM " + table + " WHERE object_id = ? AND version = ?")) {
            ps.setString(1, objectId);
            ps.setLong(2, version);
            try (ResultSet rs = ps.executeQuery()) {
                assertTrue(rs.next(), "Missing row in " + table + " for " + objectId + " v" + version);
                return rs.getString(1);
            }
        }
    }

    private static String flattenMessages(Throwable t) {
        StringBuilder sb = new StringBuilder();
        Throwable cur = t;
        while (cur != null) {
            if (cur.getMessage() != null) {
                sb.append(cur.getMessage()).append(" | ");
            }
            cur = cur.getCause();
        }
        return sb.toString();
    }
}
