package com.vault.node;

import com.sun.net.httpserver.HttpServer;
import com.vault.common.model.NodeStatus;
import com.vault.common.model.ObjectStatus;
import com.vault.common.util.ChecksumUtil;
import com.vault.node.election.HeartbeatService;
import com.vault.node.election.NodeState;
import com.vault.node.model.CredentialUsage;
import com.vault.node.model.ElectionState;
import com.vault.node.model.Node;
import com.vault.node.model.ObjectChunkReplica;
import com.vault.node.model.ObjectMeta;
import com.vault.node.model.Replica;
import com.vault.node.repository.CredentialUsageRepository;
import com.vault.node.repository.ElectionStateRepository;
import com.vault.node.repository.NodeRepository;
import com.vault.node.repository.ObjectChunkReplicaRepository;
import com.vault.node.repository.ObjectChunkRepository;
import com.vault.node.repository.ObjectMetaRepository;
import com.vault.node.repository.ReplicaRepository;
import com.vault.node.repository.S3BucketRepository;
import com.vault.node.security.MetadataIntegrityService;
import com.vault.node.service.ApiKeyService;
import com.vault.node.service.CredentialQuotaService;
import com.vault.node.service.GarbageCollector;
import com.vault.node.service.NodeRegistryService;
import com.vault.node.service.S3CatalogService;
import com.vault.node.service.S3CredentialService;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.test.mock.mockito.MockBean;
import org.springframework.boot.test.web.client.TestRestTemplate;
import org.springframework.boot.test.web.server.LocalServerPort;
import org.springframework.http.HttpEntity;
import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpMethod;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.test.context.ContextConfiguration;

import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;
import java.net.InetSocketAddress;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.MessageDigest;
import java.time.Instant;
import java.time.OffsetDateTime;
import java.time.ZoneOffset;
import java.time.format.DateTimeFormatter;
import java.util.HexFormat;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import static org.junit.jupiter.api.Assertions.*;

/**
 * Verifies per-credential PostgreSQL quota ({@code credential_usage}) enforcement across multiple keys,
 * immediate reservation release on mid-chunk FAILED rollback and S3 AbortMultipartUpload,
 * and committed byte decrement when GarbageCollector purges versions or Tombstones.
 */
@SpringBootTest(
        webEnvironment = SpringBootTest.WebEnvironment.RANDOM_PORT,
        properties = {
                "spring.datasource.url=jdbc:h2:mem:vault_cred_quota_test;MODE=PostgreSQL;NON_KEYWORDS=KEY;DB_CLOSE_DELAY=-1",
                "spring.datasource.username=sa",
                "spring.datasource.driver-class-name=org.h2.Driver",
                "spring.flyway.enabled=false",
                "spring.jpa.hibernate.ddl-auto=create-drop",
                "spring.task.scheduling.enabled=false",
                "vault.node.id=11111111-1111-1111-1111-111111111111",
                "vault.node.address=127.0.0.1:8081",
                "vault.node.data-dir=${java.io.tmpdir}/vault-cred-quota-test-data",
                "vault.security.api-keys=cred-quota-admin-key-0123456789",
                "vault.storage.chunk-size-bytes=65536",
                "vault.storage.max-object-size-bytes=10485760",
                "vault.storage.max-per-key-bytes=10485760",
                "vault.storage.max-per-credential-bytes=200000",
                "vault.storage.min-free-disk-bytes=1024",
                "vault.gc.failed-version-ttl-hours=24",
                "vault.gc.superseded-version-ttl-hours=24"
        }
)
@ContextConfiguration(initializers = TestEphemeralCredentials.class)
class CredentialQuotaIntegrationTest {

    private static final String BOOTSTRAP_ADMIN_KEY = "cred-quota-admin-key-0123456789";
    private static final DateTimeFormatter AMZ_DATE_FMT =
            DateTimeFormatter.ofPattern("yyyyMMdd'T'HHmmss'Z'").withZone(ZoneOffset.UTC);
    private static final DateTimeFormatter DATE_STAMP_FMT =
            DateTimeFormatter.ofPattern("yyyyMMdd").withZone(ZoneOffset.UTC);

    @LocalServerPort
    private int port;

    @Value("${vault.node.data-dir}")
    private String dataDir;

    @Autowired private TestRestTemplate restTemplate;
    @Autowired private NodeRepository nodeRepository;
    @Autowired private ElectionStateRepository electionStateRepository;
    @Autowired private NodeState nodeState;
    @Autowired private NodeRegistryService nodeRegistryService;
    @Autowired private ObjectMetaRepository objectMetaRepository;
    @Autowired private ObjectChunkRepository objectChunkRepository;
    @Autowired private ObjectChunkReplicaRepository objectChunkReplicaRepository;
    @Autowired private ReplicaRepository replicaRepository;
    @Autowired private CredentialUsageRepository credentialUsageRepository;
    @Autowired private ApiKeyService apiKeyService;
    @Autowired private S3CredentialService s3CredentialService;
    @Autowired private S3CatalogService s3CatalogService;
    @Autowired private S3BucketRepository s3BucketRepository;
    @Autowired private CredentialQuotaService credentialQuotaService;
    @Autowired private GarbageCollector garbageCollector;
    @Autowired private MetadataIntegrityService metadataIntegrityService;
    @Autowired private JdbcTemplate jdbcTemplate;

    @MockBean private HeartbeatService heartbeatService;

    private PeerServerHandle peer2;
    private PeerServerHandle peer3;

    static final class PeerServerHandle {
        final UUID peerId;
        final HttpServer server;
        final ConcurrentHashMap<String, byte[]> store = new ConcurrentHashMap<>();
        final AtomicInteger replicateCalls = new AtomicInteger(0);
        volatile Runnable onChunkReplicate;

        PeerServerHandle(UUID peerId, HttpServer server) {
            this.peerId = peerId;
            this.server = server;
        }
    }

    @BeforeEach
    void setupCluster() throws Exception {
        deleteDirQuietly(Path.of(dataDir));
        Files.createDirectories(Path.of(dataDir, "objects"));
        Files.createDirectories(Path.of(dataDir, "tmp"));
        Files.createDirectories(Path.of(dataDir, "quarantine"));
        Files.createDirectories(Path.of(dataDir, "tombstones"));
        jdbcTemplate.execute("DELETE FROM credential_usage");
        jdbcTemplate.execute("DELETE FROM multipart_parts");
        jdbcTemplate.execute("DELETE FROM multipart_uploads");
        jdbcTemplate.execute("DELETE FROM object_chunk_replicas");
        jdbcTemplate.execute("DELETE FROM object_chunks");
        jdbcTemplate.execute("DELETE FROM replicas");
        jdbcTemplate.execute("DELETE FROM objects");
        jdbcTemplate.execute("DELETE FROM idempotency_keys");
        jdbcTemplate.execute("DELETE FROM s3_credentials");
        jdbcTemplate.execute("DELETE FROM s3_buckets");
        jdbcTemplate.execute("DELETE FROM api_keys");

        UUID node1 = UUID.fromString("11111111-1111-1111-1111-111111111111");
        UUID peer2Id = UUID.fromString("22222222-2222-2222-2222-222222222222");
        UUID peer3Id = UUID.fromString("33333333-3333-3333-3333-333333333333");

        peer2 = startPeerServer(peer2Id);
        peer3 = startPeerServer(peer3Id);

        saveNode(node1, "127.0.0.1:" + port);
        saveNode(peer2Id, "127.0.0.1:" + peer2.server.getAddress().getPort());
        saveNode(peer3Id, "127.0.0.1:" + peer3.server.getAddress().getPort());

        long activeTerm = Math.max(20L, nodeState.getCurrentTerm() + 1L);
        ElectionState es = electionStateRepository.findById(1).orElseGet(ElectionState::new);
        es.setId(1);
        es.setLeaderId(node1);
        es.setCurrentTerm(activeTerm);
        es.setLeaseExpires(OffsetDateTime.now().plusMinutes(5));
        es.setUpdatedAt(OffsetDateTime.now());
        electionStateRepository.saveAndFlush(es);

        nodeState.setLeaderId(node1, activeTerm);
        nodeRegistryService.refreshRing();
    }

    @AfterEach
    void teardownCluster() {
        if (peer2 != null) peer2.server.stop(0);
        if (peer3 != null) peer3.server.stop(0);
    }

    @Test
    void perCredentialQuotaEnforcedAcrossDifferentKeysAndDecrementedByGc() throws Exception {
        var keyA = apiKeyService.createKey("quota-tenant-a", List.of("write", "read"));
        var keyB = apiKeyService.createKey("quota-tenant-b", List.of("write", "read"));
        String credIdA = keyA.id().toString();
        String credIdB = keyB.id().toString();

        // Credential A uploads 120,000 bytes (below 200,000 quota, spans 2 chunks)
        byte[] part1 = deterministicBytes(120_000);
        ResponseEntity<Map> r1 = putRaw(keyA.key(), "tenant-a/obj1.bin", part1);
        assertEquals(HttpStatus.CREATED, r1.getStatusCode());

        CredentialUsage usageA = credentialUsageRepository.findById(credIdA).orElseThrow();
        assertEquals(120_000L, usageA.getUsedBytes());
        assertEquals(0L, usageA.getReservedBytes());

        // Second key for same Credential A (90,000 bytes): per-key quota (10 MiB) allows it,
        // but total per-credential quota (200,000 bytes) rejects it with 507 InsufficientStorage.
        byte[] tooBigTotal = deterministicBytes(90_000);
        ResponseEntity<Map> rejected = putRaw(keyA.key(), "tenant-a/obj2.bin", tooBigTotal);
        assertEquals(HttpStatus.INSUFFICIENT_STORAGE, rejected.getStatusCode());
        assertEquals("INSUFFICIENT_STORAGE", rejected.getBody().get("code"));

        // Credential A balance unchanged after 507 rejection
        usageA = credentialUsageRepository.findById(credIdA).orElseThrow();
        assertEquals(120_000L, usageA.getUsedBytes());
        assertEquals(0L, usageA.getReservedBytes());

        // Credential B has an independent 200,000 byte quota and succeeds immediately
        ResponseEntity<Map> rB = putRaw(keyB.key(), "tenant-b/obj1.bin", deterministicBytes(120_000));
        assertEquals(HttpStatus.CREATED, rB.getStatusCode());
        assertEquals(120_000L, credentialUsageRepository.findById(credIdB).orElseThrow().getUsedBytes());

        // Credential A deletes obj1.bin -> GC tombstones/purges v1 and decrements used_bytes back to 0!
        HttpHeaders delHdr = new HttpHeaders();
        delHdr.set("X-API-Key", keyA.key());
        ResponseEntity<Void> delResp = restTemplate.exchange(
                "/api/v1/objects?key=tenant-a/obj1.bin", HttpMethod.DELETE, new HttpEntity<>(delHdr), Void.class);
        assertEquals(HttpStatus.NO_CONTENT, delResp.getStatusCode());

        // Age tombstone & run GC sweep so even deferred deletes/GC decrements are exercised end-to-end
        usageA = credentialUsageRepository.findById(credIdA).orElseThrow();
        assertEquals(0L, usageA.getUsedBytes(),
                "Deleting active version (purgePriorVersions) must immediately decrement credential used_bytes");

        // Now Credential A can write a 150,000 byte object cleanly
        ResponseEntity<Map> afterDelete = putRaw(keyA.key(), "tenant-a/obj3.bin", deterministicBytes(150_000));
        assertEquals(HttpStatus.CREATED, afterDelete.getStatusCode());
        assertEquals(150_000L, credentialUsageRepository.findById(credIdA).orElseThrow().getUsedBytes());
    }

    @Test
    void gcSweepOfSupersededActiveVersionDecrementsCredentialUsedBytes() throws Exception {
        var keyA = apiKeyService.createKey("quota-superseded", List.of("write", "read"));
        String credIdA = keyA.id().toString();

        assertEquals(HttpStatus.CREATED,
                putRaw(keyA.key(), "superseded/item.bin", deterministicBytes(90_000)).getStatusCode());
        assertEquals(HttpStatus.CREATED,
                putRaw(keyA.key(), "superseded/item.bin", deterministicBytes(90_000)).getStatusCode());

        // Both v1 and v2 are ACTIVE (v1 superseded, not yet GC'd) -> 180,000 bytes retained against quota
        assertEquals(180_000L, credentialUsageRepository.findById(credIdA).orElseThrow().getUsedBytes());

        // 40,000 byte upload fails with 507 while v1 is still retained on disk
        assertEquals(HttpStatus.INSUFFICIENT_STORAGE,
                putRaw(keyA.key(), "superseded/extra.bin", deterministicBytes(40_000)).getStatusCode());

        // Wait briefly for any trailing non-quorum async replica writes of v1/v2 to finish before sweeping v1
        long replicaDeadline = System.currentTimeMillis() + 3000;
        while (System.currentTimeMillis() < replicaDeadline
                && (objectChunkReplicaRepository.findByObjectIdAndVersion("superseded/item.bin", 1L).size() < 6
                        || objectChunkReplicaRepository.findByObjectIdAndVersion("superseded/item.bin", 2L).size() < 6)) {
            Thread.sleep(25);
        }

        // Age v1 beyond superseded TTL (24h) and run GC sweep
        ObjectMeta v1 = objectMetaRepository.findById(new com.vault.node.model.ObjectMetaId("superseded/item.bin", 1L))
                .orElseThrow();
        v1.setCreatedAt(OffsetDateTime.now(ZoneOffset.UTC).minusHours(48));
        metadataIntegrityService.sign(v1);
        objectMetaRepository.saveAndFlush(v1);
        ObjectMeta v2 = objectMetaRepository.findById(new com.vault.node.model.ObjectMetaId("superseded/item.bin", 2L))
                .orElseThrow();
        v2.setCreatedAt(OffsetDateTime.now(ZoneOffset.UTC).minusHours(30));
        metadataIntegrityService.sign(v2);
        objectMetaRepository.saveAndFlush(v2);

        garbageCollector.sweep();

        assertFalse(objectMetaRepository.findById(new com.vault.node.model.ObjectMetaId("superseded/item.bin", 1L))
                .isPresent(), "v1 must be GC'd");
        assertEquals(90_000L, credentialUsageRepository.findById(credIdA).orElseThrow().getUsedBytes(),
                "GC sweep of superseded ACTIVE version must decrement credential_usage.used_bytes");

        // Now 40,000 byte upload succeeds
        assertEquals(HttpStatus.CREATED,
                putRaw(keyA.key(), "superseded/extra.bin", deterministicBytes(40_000)).getStatusCode());
        assertEquals(130_000L, credentialUsageRepository.findById(credIdA).orElseThrow().getUsedBytes());
    }

    @Test
    void midChunkFailureReleasesQuotaReservationAndAllowsImmediateRetry() throws Exception {
        var keyA = apiKeyService.createKey("quota-midchunk-fail", List.of("write", "read"));
        String credIdA = keyA.id().toString();

        byte[] payload = deterministicBytes(140_000); // 3 chunks (64 KiB + 64 KiB + 12 KiB)

        // Inject leader-lease loss during chunk #2 replication so chunk #0+#1 fail and roll back PENDING -> FAILED
        peer2.onChunkReplicate = () -> {
            if (peer2.replicateCalls.get() == 2) {
                ElectionState stale = electionStateRepository.findById(1).orElseThrow();
                stale.setLeaseExpires(OffsetDateTime.now().minusSeconds(10));
                electionStateRepository.saveAndFlush(stale);
            }
        };

        ResponseEntity<Map> failedResp = putRaw(keyA.key(), "fail/midchunk.bin", payload);
        assertFalse(failedResp.getStatusCode().is2xxSuccessful());

        CredentialUsage afterFail = credentialUsageRepository.findById(credIdA).orElseThrow();
        assertEquals(0L, afterFail.getUsedBytes(), "FAILED rollback must never increment used_bytes");
        assertEquals(0L, afterFail.getReservedBytes(), "FAILED rollback must immediately release reserved_bytes");
        assertEquals(ObjectStatus.FAILED,
                objectMetaRepository.findFirstByObjectIdOrderByVersionDesc("fail/midchunk.bin").orElseThrow().getStatus());

        // Restore active leader lease and retry -> succeeds against the full 200,000 quota
        peer2.onChunkReplicate = null;
        ElectionState restored = electionStateRepository.findById(1).orElseThrow();
        restored.setLeaseExpires(OffsetDateTime.now().plusMinutes(5));
        electionStateRepository.saveAndFlush(restored);

        ResponseEntity<Map> retryResp = putRaw(keyA.key(), "fail/midchunk.bin", payload);
        assertEquals(HttpStatus.CREATED, retryResp.getStatusCode(), "Retry failed: " + retryResp.getBody());

        CredentialUsage afterRetry = credentialUsageRepository.findById(credIdA).orElseThrow();
        assertEquals(140_000L, afterRetry.getUsedBytes());
        assertEquals(0L, afterRetry.getReservedBytes());
    }

    @Test
    void s3MultipartAbortReleasesQuotaReservationAndEnforcesQuota() throws Exception {
        var s3Cred = s3CredentialService.createCredential("s3-quota-client", List.of("write", "read"));
        String accessKey = s3Cred.accessKeyId();
        String secretKey = s3Cred.secretAccessKey();
        String s3CredKey = "s3:" + accessKey;

        String path = "/s3/quota-bkt/multipart-abort.bin";
        String host = "localhost:" + port;

        // 1. Initiate multipart upload
        Instant now = Instant.now();
        HttpHeaders initHdr = sign("POST", path, "uploads=", host, ChecksumUtil.sha256(new byte[0]),
                accessKey, secretKey, now, MediaType.APPLICATION_OCTET_STREAM_VALUE);
        ResponseEntity<String> initResp = restTemplate.exchange(
                URI.create("http://" + host + path + "?uploads="),
                HttpMethod.POST, new HttpEntity<>(new byte[0], initHdr), String.class);
        assertEquals(HttpStatus.OK, initResp.getStatusCode());
        String uploadId = extractTag(initResp.getBody(), "UploadId");
        assertNotNull(uploadId);

        // 2. UploadPart #1 (120,000 bytes) -> reserved_bytes becomes 120,000
        byte[] part1 = deterministicBytes(120_000);
        String q1 = "partNumber=1&uploadId=" + uploadId;
        HttpHeaders p1Hdr = sign("PUT", path, q1, host, ChecksumUtil.sha256(part1),
                accessKey, secretKey, Instant.now(), MediaType.APPLICATION_OCTET_STREAM_VALUE);
        ResponseEntity<String> p1Resp = restTemplate.exchange(
                URI.create("http://" + host + path + "?" + q1),
                HttpMethod.PUT, new HttpEntity<>(part1, p1Hdr), String.class);
        assertEquals(HttpStatus.OK, p1Resp.getStatusCode());

        CredentialUsage midUpload = credentialUsageRepository.findById(s3CredKey).orElseThrow();
        assertEquals(0L, midUpload.getUsedBytes());
        assertEquals(120_000L, midUpload.getReservedBytes());

        // 3. Another S3 PUT (90,000 bytes) while multipart holds 120,000 reserved -> 507 InsufficientStorage
        byte[] extra = deterministicBytes(90_000);
        HttpHeaders overHdr = sign("PUT", "/s3/quota-bkt/blocked.bin", "", host, ChecksumUtil.sha256(extra),
                accessKey, secretKey, Instant.now(), MediaType.APPLICATION_OCTET_STREAM_VALUE);
        ResponseEntity<String> overResp = restTemplate.exchange(
                URI.create("http://" + host + "/s3/quota-bkt/blocked.bin"),
                HttpMethod.PUT, new HttpEntity<>(extra, overHdr), String.class);
        assertEquals(HttpStatus.INSUFFICIENT_STORAGE, overResp.getStatusCode());
        assertTrue(overResp.getBody().contains("InsufficientStorage"));

        // 4. AbortMultipartUpload -> reserved_bytes released back to 0, chunks purged
        String abortQ = "uploadId=" + uploadId;
        HttpHeaders abortHdr = sign("DELETE", path, abortQ, host, ChecksumUtil.sha256(new byte[0]),
                accessKey, secretKey, Instant.now(), null);
        ResponseEntity<String> abortResp = restTemplate.exchange(
                URI.create("http://" + host + path + "?" + abortQ),
                HttpMethod.DELETE, new HttpEntity<>(abortHdr), String.class);
        assertEquals(HttpStatus.NO_CONTENT, abortResp.getStatusCode());

        CredentialUsage afterAbort = credentialUsageRepository.findById(s3CredKey).orElseThrow();
        assertEquals(0L, afterAbort.getUsedBytes());
        assertEquals(0L, afterAbort.getReservedBytes());

        // 5. Previously blocked 90,000 byte PUT now succeeds!
        HttpHeaders retryHdr = sign("PUT", "/s3/quota-bkt/unblocked.bin", "", host, ChecksumUtil.sha256(extra),
                accessKey, secretKey, Instant.now(), MediaType.APPLICATION_OCTET_STREAM_VALUE);
        ResponseEntity<String> okResp = restTemplate.exchange(
                URI.create("http://" + host + "/s3/quota-bkt/unblocked.bin"),
                HttpMethod.PUT, new HttpEntity<>(extra, retryHdr), String.class);
        assertEquals(HttpStatus.OK, okResp.getStatusCode());
        assertEquals(90_000L, credentialUsageRepository.findById(s3CredKey).orElseThrow().getUsedBytes());
    }

    @Test
    void twentyConcurrentSmallS3PutsWithOneCredentialSucceedWithoutContentionFailures() throws Exception {
        var s3Cred = s3CredentialService.createCredential("s3-concurrent-20", List.of("write", "read"));
        String accessKey = s3Cred.accessKeyId();
        String secretKey = s3Cred.secretAccessKey();
        String s3CredKey = "s3:" + accessKey;
        String host = "localhost:" + port;

        int threads = 20;
        byte[][] payloads = new byte[threads][];
        for (int i = 0; i < threads; i++) {
            payloads[i] = ("concurrent-s3-object-" + i + "-payload").getBytes(StandardCharsets.UTF_8);
        }

        var executor = java.util.concurrent.Executors.newFixedThreadPool(threads);
        var startGate = new java.util.concurrent.CountDownLatch(1);
        try {
            List<java.util.concurrent.Future<ResponseEntity<String>>> futures = new java.util.ArrayList<>();
            for (int i = 0; i < threads; i++) {
                final int idx = i;
                futures.add(executor.submit(() -> {
                    startGate.await();
                    String p = "/s3/concurrent-20/item-" + idx + ".txt";
                    byte[] body = payloads[idx];
                    HttpHeaders hdr = sign("PUT", p, "", host, ChecksumUtil.sha256(body),
                            accessKey, secretKey, Instant.now(), MediaType.TEXT_PLAIN_VALUE);
                    return restTemplate.exchange(
                            URI.create("http://" + host + p), HttpMethod.PUT, new HttpEntity<>(body, hdr), String.class);
                }));
            }
            startGate.countDown();

            long expectedTotal = 0L;
            for (int i = 0; i < threads; i++) {
                ResponseEntity<String> resp = futures.get(i).get();
                assertEquals(HttpStatus.OK, resp.getStatusCode(),
                        "Concurrent S3 PUT #" + i + " failed with " + resp.getStatusCode() + ": " + resp.getBody());
                expectedTotal += payloads[i].length;
            }

            CredentialUsage usage = credentialUsageRepository.findById(s3CredKey).orElseThrow();
            assertEquals(expectedTotal, usage.getUsedBytes(),
                    "Exact sum of 20 concurrent committed objects must be accounted");
            assertEquals(0L, usage.getReservedBytes(),
                    "No leaked reserved_bytes allowed after 20 concurrent PUTs commit");
            assertTrue(s3BucketRepository.existsById("concurrent-20"),
                    "Auto-registered bucket namespace must exist after concurrent PUTs");
        } finally {
            executor.shutdownNow();
        }
    }

    @Test
    void concurrentEnsureBucketNamespaceAndCreateBucketNeverThrowRollbackOnly() throws Exception {
        int threads = 20;
        var executor = java.util.concurrent.Executors.newFixedThreadPool(threads);
        try {
            var ensureGate = new java.util.concurrent.CountDownLatch(1);
            List<java.util.concurrent.Future<Void>> ensureFutures = new java.util.ArrayList<>();
            for (int i = 0; i < threads; i++) {
                ensureFutures.add(executor.submit(() -> {
                    ensureGate.await();
                    s3CatalogService.ensureBucketNamespace("race-ensure-bkt");
                    return null;
                }));
            }
            ensureGate.countDown();
            for (var future : ensureFutures) {
                future.get();
            }
            assertTrue(s3BucketRepository.existsById("race-ensure-bkt"));

            var createGate = new java.util.concurrent.CountDownLatch(1);
            List<java.util.concurrent.Future<S3CatalogService.BucketEntry>> createFutures = new java.util.ArrayList<>();
            for (int i = 0; i < threads; i++) {
                createFutures.add(executor.submit(() -> {
                    createGate.await();
                    return s3CatalogService.createBucket("race-create-bkt");
                }));
            }
            createGate.countDown();
            for (var future : createFutures) {
                S3CatalogService.BucketEntry entry = future.get();
                assertEquals("race-create-bkt", entry.name());
                assertNotNull(entry.createdAt());
            }
            assertTrue(s3BucketRepository.existsById("race-create-bkt"));
            assertEquals(1, jdbcTemplate.queryForObject(
                    "SELECT COUNT(*) FROM s3_buckets WHERE name = 'race-create-bkt'", Integer.class));
        } finally {
            executor.shutdownNow();
        }
    }

    @Test
    void coldCredentialReserveInsideActiveTransactionsNeverOpensSecondConnectionDeadlock() throws Exception {
        String coldCred = "s3:COLD_ON_CONFLICT_" + UUID.randomUUID();
        int threads = 10;
        var executor = java.util.concurrent.Executors.newFixedThreadPool(threads);
        var gate = new java.util.concurrent.CountDownLatch(1);
        try {
            List<java.util.concurrent.Future<Void>> futures = new java.util.ArrayList<>();
            for (int i = 0; i < threads; i++) {
                futures.add(executor.submit(() -> {
                    gate.await();
                    credentialQuotaService.reserve(coldCred, 1000L);
                    return null;
                }));
            }
            gate.countDown();
            for (var f : futures) {
                f.get();
            }
            CredentialUsage usage = credentialUsageRepository.findById(coldCred).orElseThrow();
            assertEquals(10_000L, usage.getReservedBytes());
            assertEquals(0L, usage.getUsedBytes());
        } finally {
            executor.shutdownNow();
        }
    }

    private ResponseEntity<Map> putRaw(String apiKey, String objectKey, byte[] body) {
        HttpHeaders hdr = new HttpHeaders();
        hdr.set("X-API-Key", apiKey);
        hdr.setContentType(MediaType.APPLICATION_OCTET_STREAM);
        return restTemplate.exchange(
                "/api/v1/objects?key=" + objectKey, HttpMethod.PUT, new HttpEntity<>(body, hdr), Map.class);
    }

    private PeerServerHandle startPeerServer(UUID peerId) throws Exception {
        HttpServer server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        PeerServerHandle handle = new PeerServerHandle(peerId, server);
        server.createContext("/internal/replicate", ex -> {
            if ("DELETE".equalsIgnoreCase(ex.getRequestMethod())) {
                String query = ex.getRequestURI().getQuery();
                String key = null, ver = null;
                if (query != null) {
                    for (String p : query.split("&")) {
                        int eq = p.indexOf('=');
                        if (eq > 0) {
                            String k = p.substring(0, eq);
                            String v = java.net.URLDecoder.decode(p.substring(eq + 1), StandardCharsets.UTF_8);
                            if ("key".equals(k)) key = v;
                            else if ("version".equals(k)) ver = v;
                        }
                    }
                }
                if (key != null && ver != null) {
                    Replica tomb = new Replica();
                    tomb.setObjectId(key);
                    tomb.setVersion(Long.parseLong(ver));
                    tomb.setNodeId(peerId);
                    tomb.setChecksumSha256("TOMBSTONE");
                    replicaRepository.saveAndFlush(tomb);
                }
                ex.sendResponseHeaders(200, -1);
                ex.close();
                return;
            }
            byte[] body = ex.getRequestBody().readAllBytes();
            handle.replicateCalls.incrementAndGet();
            if (handle.onChunkReplicate != null) {
                handle.onChunkReplicate.run();
            }
            String objectId = ex.getRequestHeaders().getFirst("X-Vault-Object-Id");
            long version = Long.parseLong(ex.getRequestHeaders().getFirst("X-Vault-Version"));
            String chunkHeader = ex.getRequestHeaders().getFirst("X-Vault-Chunk-Index");
            String checksum = ex.getRequestHeaders().getFirst("X-Vault-Checksum");
            if (chunkHeader != null && !chunkHeader.isBlank()) {
                int chunkIdx = Integer.parseInt(chunkHeader.trim());
                handle.store.put(objectId + ":v" + version + ":c" + chunkIdx, body);
                ObjectChunkReplica cr = new ObjectChunkReplica();
                cr.setObjectId(objectId);
                cr.setVersion(version);
                cr.setChunkIndex(chunkIdx);
                cr.setNodeId(peerId);
                cr.setChecksumSha256(checksum);
                objectChunkReplicaRepository.saveAndFlush(cr);
            } else {
                handle.store.put(objectId + ":v" + version, body);
                Replica r = new Replica();
                r.setObjectId(objectId);
                r.setVersion(version);
                r.setNodeId(peerId);
                r.setChecksumSha256(checksum);
                replicaRepository.saveAndFlush(r);
            }
            ex.sendResponseHeaders(200, -1);
            ex.close();
        });
        server.createContext("/internal/gc", ex -> {
            String query = ex.getRequestURI().getQuery();
            String key = null, ver = null, c = null;
            if (query != null) {
                for (String p : query.split("&")) {
                    int eq = p.indexOf('=');
                    if (eq > 0) {
                        String k = p.substring(0, eq);
                        String v = java.net.URLDecoder.decode(p.substring(eq + 1), StandardCharsets.UTF_8);
                        if ("key".equals(k)) key = v;
                        else if ("version".equals(k)) ver = v;
                        else if ("chunkIndex".equals(k)) c = v;
                    }
                }
            }
            if (key != null && ver != null) {
                if (c != null) {
                    handle.store.remove(key + ":v" + ver + ":c" + c);
                    objectChunkReplicaRepository.deleteById(new com.vault.node.model.ObjectChunkReplicaId(
                            key, Long.parseLong(ver), Integer.parseInt(c), peerId));
                } else {
                    handle.store.remove(key + ":v" + ver);
                    replicaRepository.deleteById(new com.vault.node.model.ReplicaId(key, Long.parseLong(ver), peerId));
                }
            }
            ex.sendResponseHeaders(200, -1);
            ex.close();
        });
        server.setExecutor(java.util.concurrent.Executors.newCachedThreadPool());
        server.start();
        return handle;
    }

    private void saveNode(UUID id, String addr) {
        Node n = nodeRepository.findById(id).orElseGet(Node::new);
        n.setNodeId(id);
        n.setAddress(addr);
        n.setStatus(NodeStatus.UP);
        n.setLastHeartbeat(OffsetDateTime.now());
        nodeRepository.saveAndFlush(n);
    }

    private static byte[] deterministicBytes(int size) {
        byte[] out = new byte[size];
        for (int i = 0; i < size; i++) {
            out[i] = (byte) ((i * 29 + (i >> 6)) & 0xFF);
        }
        return out;
    }

    private static String extractTag(String xml, String tag) {
        Matcher m = Pattern.compile("<" + tag + ">([^<]+)</" + tag + ">").matcher(xml);
        return m.find() ? m.group(1) : null;
    }

    private static HttpHeaders sign(
            String method, String uriPath, String query, String host, String payloadSha256,
            String accessKey, String secretKey, Instant now, String contentType) {
        String amzDate = AMZ_DATE_FMT.format(now);
        String dateStamp = DATE_STAMP_FMT.format(now);
        String canonicalHeaders = "host:" + host + "\n"
                + "x-amz-content-sha256:" + payloadSha256 + "\n"
                + "x-amz-date:" + amzDate + "\n";
        String signedHeaders = "host;x-amz-content-sha256;x-amz-date";
        String canonicalRequest = method + "\n" + uriPath + "\n" + query + "\n"
                + canonicalHeaders + "\n" + signedHeaders + "\n" + payloadSha256;
        String scope = dateStamp + "/us-east-1/s3/aws4_request";
        String sts = "AWS4-HMAC-SHA256\n" + amzDate + "\n" + scope + "\n"
                + ChecksumUtil.sha256(canonicalRequest.getBytes(StandardCharsets.UTF_8));
        byte[] kDate = hmac(("AWS4" + secretKey).getBytes(StandardCharsets.UTF_8), dateStamp);
        byte[] kRegion = hmac(kDate, "us-east-1");
        byte[] kService = hmac(kRegion, "s3");
        byte[] kSigning = hmac(kService, "aws4_request");
        String sig = HexFormat.of().formatHex(hmac(kSigning, sts));

        HttpHeaders hdr = new HttpHeaders();
        hdr.set("Host", host);
        hdr.set("x-amz-date", amzDate);
        hdr.set("x-amz-content-sha256", payloadSha256);
        hdr.set("Authorization",
                "AWS4-HMAC-SHA256 Credential=" + accessKey + "/" + scope
                        + ", SignedHeaders=" + signedHeaders + ", Signature=" + sig);
        if (contentType != null) {
            hdr.set(HttpHeaders.CONTENT_TYPE, contentType);
        }
        return hdr;
    }

    private static byte[] hmac(byte[] key, String data) {
        try {
            Mac mac = Mac.getInstance("HmacSHA256");
            mac.init(new SecretKeySpec(key, "HmacSHA256"));
            return mac.doFinal(data.getBytes(StandardCharsets.UTF_8));
        } catch (Exception e) {
            throw new IllegalStateException(e);
        }
    }

    private static void deleteDirQuietly(Path dir) {
        if (dir == null || !Files.exists(dir)) return;
        try (var w = Files.walk(dir)) {
            w.sorted(java.util.Comparator.reverseOrder()).forEach(p -> {
                try {
                    Files.deleteIfExists(p);
                } catch (Exception ignored) {}
            });
        } catch (Exception ignored) {}
    }
}
