package com.vault.node.service;

import com.sun.net.httpserver.HttpServer;
import com.vault.common.model.DurabilityTier;
import com.vault.common.model.NodeStatus;
import com.vault.common.model.ObjectStatus;
import com.vault.common.model.ReplicaStatus;
import com.vault.common.util.ChecksumUtil;
import com.vault.node.TestEphemeralCredentials;
import com.vault.node.election.HeartbeatService;
import com.vault.node.election.NodeState;
import com.vault.node.model.Node;
import com.vault.node.model.ObjectMeta;
import com.vault.node.model.ObjectMetaId;
import com.vault.node.model.Replica;
import com.vault.node.repository.NodeRepository;
import com.vault.node.repository.ObjectMetaRepository;
import com.vault.node.repository.ReplicaRepository;
import com.vault.node.security.MetadataIntegrityService;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.test.mock.mockito.MockBean;
import org.springframework.boot.test.web.client.TestRestTemplate;
import org.springframework.http.HttpEntity;
import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpMethod;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.jdbc.core.namedparam.MapSqlParameterSource;
import org.springframework.jdbc.core.namedparam.NamedParameterJdbcTemplate;
import org.springframework.test.context.ContextConfiguration;
import org.springframework.test.util.ReflectionTestUtils;

import java.io.ByteArrayInputStream;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.sql.Timestamp;
import java.time.Instant;
import java.time.OffsetDateTime;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.UUID;
import java.util.concurrent.Callable;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicReference;
import java.util.stream.Collectors;

import static org.junit.jupiter.api.Assertions.*;

@SpringBootTest(
        webEnvironment = SpringBootTest.WebEnvironment.RANDOM_PORT,
        properties = {
                "spring.datasource.url=jdbc:h2:mem:vault_concurrency_test;MODE=PostgreSQL;NON_KEYWORDS=KEY;DB_CLOSE_DELAY=-1",
                "spring.datasource.username=sa",
                "spring.datasource.driver-class-name=org.h2.Driver",
                "spring.flyway.enabled=false",
                "spring.jpa.hibernate.ddl-auto=create-drop",
                "vault.node.id=11111111-1111-1111-1111-111111111111",
                "vault.node.address=127.0.0.1:8081",
                "vault.node.data-dir=${java.io.tmpdir}/vault-concurrency-init",
                "vault.security.rate-limit-write-per-sec=200",
                "vault.security.rate-limit-read-per-sec=200",
                "vault.replication.timeout-ms=5000",
                "vault.gc.tombstone-ttl-hours=72",
                "vault.gc.failed-version-ttl-hours=24",
                "vault.gc.superseded-version-ttl-hours=24"
        }
)
@ContextConfiguration(initializers = TestEphemeralCredentials.class)
class ConcurrencyAndRaceRegressionTest {

    private static final UUID SELF_ID = UUID.fromString("11111111-1111-1111-1111-111111111111");
    private static final UUID PEER_2_ID = UUID.fromString("22222222-2222-2222-2222-222222222222");
    private static final String API_KEY = TestEphemeralCredentials.clientKey();
    private static final String NODE_SECRET = TestEphemeralCredentials.nodeCredential();

    @TempDir
    Path tempDir;

    @Autowired private TestRestTemplate restTemplate;
    @Autowired private NodeRepository nodeRepository;
    @Autowired private ObjectMetaRepository objectMetaRepository;
    @Autowired private ReplicaRepository replicaRepository;
    @Autowired private NamedParameterJdbcTemplate jdbcTemplate;
    @Autowired private LocalStorageService localStorageService;
    @Autowired private NodeRegistryService nodeRegistryService;
    @Autowired private NodeState nodeState;
    @Autowired private GarbageCollector garbageCollector;
    @Autowired private MetadataIntegrityService metadataIntegrityService;

    @MockBean private HeartbeatService heartbeatService;

    private HttpServer peer2;
    private final Map<String, byte[]> peer2Store = new java.util.concurrent.ConcurrentHashMap<>();
    private final AtomicReference<CountDownLatch> peerEnteredLatch = new AtomicReference<>();
    private final AtomicReference<CountDownLatch> peerReleaseLatch = new AtomicReference<>();
    private final AtomicBoolean failPeerGc = new AtomicBoolean(false);

    @BeforeEach
    void setUp() throws Exception {
        ReflectionTestUtils.setField(localStorageService, "dataDirStr", tempDir.toString());
        localStorageService.init();
        ReflectionTestUtils.setField(garbageCollector, "dataDirStr", tempDir.toString());

        peer2Store.clear();
        peerEnteredLatch.set(null);
        peerReleaseLatch.set(null);
        failPeerGc.set(false);

        peer2 = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        peer2.createContext("/internal/replicate", ex -> {
            byte[] body = ex.getRequestBody().readAllBytes();
            String key = ex.getRequestHeaders().getFirst("X-Vault-Object-Id");
            String ver = ex.getRequestHeaders().getFirst("X-Vault-Version");
            if (key != null && ver != null) {
                peer2Store.put(key + "|" + ver, body);
            }
            CountDownLatch entered = peerEnteredLatch.get();
            if (entered != null) {
                entered.countDown();
            }
            CountDownLatch release = peerReleaseLatch.get();
            if (release != null) {
                try {
                    release.await(5, TimeUnit.SECONDS);
                } catch (InterruptedException ignored) {}
            }
            ex.sendResponseHeaders(200, -1);
            ex.close();
        });
        peer2.createContext("/internal/objects", ex -> {
            String query = ex.getRequestURI().getQuery();
            String key = extractQueryParam(query, "key");
            String ver = extractQueryParam(query, "version");
            byte[] data = peer2Store.get(key + "|" + ver);
            if (data == null) {
                ex.sendResponseHeaders(404, -1);
                ex.close();
                return;
            }
            ex.sendResponseHeaders(200, data.length);
            try (var os = ex.getResponseBody()) {
                os.write(data);
            }
        });
        peer2.createContext("/internal/gc", ex -> {
            int code = failPeerGc.get() ? 500 : 200;
            ex.sendResponseHeaders(code, -1);
            ex.close();
        });
        peer2.start();

        jdbcTemplate.getJdbcTemplate().execute("DELETE FROM idempotency_keys");
        jdbcTemplate.getJdbcTemplate().execute("DELETE FROM replicas");
        jdbcTemplate.getJdbcTemplate().execute("DELETE FROM objects");
        jdbcTemplate.getJdbcTemplate().execute("DELETE FROM election_state");
        jdbcTemplate.getJdbcTemplate().execute("DELETE FROM nodes");

        saveNode(SELF_ID, "127.0.0.1:8081");
        saveNode(PEER_2_ID, "127.0.0.1:" + peer2.getAddress().getPort());
        nodeRegistryService.refreshRing();

        setLeaderState(SELF_ID, 1L, Timestamp.from(Instant.now().plusSeconds(60)));
        nodeState.setLeaderId(SELF_ID, 1L);
    }

    @AfterEach
    void tearDown() {
        CountDownLatch rel = peerReleaseLatch.get();
        if (rel != null) {
            rel.countDown();
        }
        if (peer2 != null) {
            peer2.stop(0);
        }
    }

    @Test
    void concurrentPutSameKeyCreatesDistinctImmutableVersionsWithoutCorruption() throws Exception {
        int threads = 4;
        ExecutorService pool = Executors.newFixedThreadPool(threads);
        CountDownLatch startGate = new CountDownLatch(1);
        List<Future<ResponseEntity<Map>>> futures = new ArrayList<>();

        try {
            for (int i = 0; i < threads; i++) {
                final byte[] payload = ("concurrent-payload-v-" + i).getBytes(StandardCharsets.UTF_8);
                futures.add(pool.submit(() -> {
                    assertTrue(startGate.await(5, TimeUnit.SECONDS));
                    return restTemplate.exchange(
                            "/api/v1/objects?key=race/concurrent.bin",
                            HttpMethod.PUT,
                            new HttpEntity<>(payload, putHeaders()),
                            Map.class);
                }));
            }
            startGate.countDown();

            Set<String> returnedChecksums = futures.stream()
                    .map(f -> {
                        try {
                            ResponseEntity<Map> resp = f.get(10, TimeUnit.SECONDS);
                            assertEquals(HttpStatus.CREATED, resp.getStatusCode());
                            return (String) resp.getBody().get("checksum");
                        } catch (Exception e) {
                            throw new RuntimeException(e);
                        }
                    })
                    .collect(Collectors.toSet());
            assertEquals(threads, returnedChecksums.size(), "Each concurrent PUT must compute its own checksum");
        } finally {
            pool.shutdownNow();
        }

        List<ObjectMeta> versions = objectMetaRepository.findByObjectIdOrderByVersionAsc("race/concurrent.bin");
        assertEquals(threads, versions.size(), "Concurrent PUTs on same key must produce 4 distinct versions");
        for (int idx = 0; idx < versions.size(); idx++) {
            ObjectMeta meta = versions.get(idx);
            assertEquals(idx + 1L, meta.getVersion());
            assertEquals(ObjectStatus.ACTIVE, meta.getStatus());
            Path diskPath = localStorageService.getFilePath("race/concurrent.bin", meta.getVersion());
            assertTrue(Files.exists(diskPath), "Disk file must exist for v" + meta.getVersion());
            assertEquals(meta.getChecksumSha256(), ChecksumUtil.sha256File(diskPath),
                    "Disk file checksum must match metadata for v" + meta.getVersion());
        }

        ResponseEntity<byte[]> latestRead = restTemplate.exchange(
                "/api/v1/objects?key=race/concurrent.bin",
                HttpMethod.GET,
                new HttpEntity<>(authHeaders()),
                byte[].class);
        assertEquals(HttpStatus.OK, latestRead.getStatusCode());
        ObjectMeta latest = versions.get(versions.size() - 1);
        assertEquals(latest.getChecksumSha256(), ChecksumUtil.sha256(latestRead.getBody()));
    }

    @Test
    void putDuringLeaderChangeFencesStaleLeaderAndRollsBackVersion() throws Exception {
        CountDownLatch entered = new CountDownLatch(1);
        CountDownLatch release = new CountDownLatch(1);
        peerEnteredLatch.set(entered);
        peerReleaseLatch.set(release);

        byte[] payload = "stale-leader-failover-payload".getBytes(StandardCharsets.UTF_8);
        ExecutorService pool = Executors.newSingleThreadExecutor();
        try {
            Future<ResponseEntity<String>> putFuture = pool.submit(() -> restTemplate.exchange(
                    "/api/v1/objects?key=failover/fenced.bin",
                    HttpMethod.PUT,
                    new HttpEntity<>(payload, putHeaders()),
                    String.class));

            assertTrue(entered.await(5, TimeUnit.SECONDS), "Replication should reach peer while lease is still checked at commit");

            // Leadership moves to PEER_2_ID at term 2 while SELF_ID hasn't noticed yet (still term 1 in NodeState)
            setLeaderState(PEER_2_ID, 2L, Timestamp.from(Instant.now().plusSeconds(60)));
            release.countDown();

            ResponseEntity<String> resp = putFuture.get(10, TimeUnit.SECONDS);
            assertEquals(HttpStatus.CONFLICT, resp.getStatusCode(),
                    "Commit after leadership change must fail with 409 Conflict instead of marking ACTIVE");
        } finally {
            release.countDown();
            pool.shutdownNow();
        }

        ObjectMeta v1 = objectMetaRepository.findById(new ObjectMetaId("failover/fenced.bin", 1L)).orElseThrow();
        assertEquals(ObjectStatus.FAILED, v1.getStatus(),
                "Fenced write version must be rolled back to FAILED, never ACTIVE");

        ResponseEntity<String> readAfterFailover = restTemplate.exchange(
                "/api/v1/objects?key=failover/fenced.bin",
                HttpMethod.GET,
                new HttpEntity<>(authHeaders()),
                String.class);
        assertEquals(HttpStatus.NOT_FOUND, readAfterFailover.getStatusCode());
    }

    @Test
    void gcRacingInFlightAndCommittedWritesNeverCorruptsOrDeletesActiveVersion() throws Exception {
        // Seed aged v1 FAILED row and local file that GC IS allowed to clean
        byte[] oldBytes = "aged-failed-v1".getBytes(StandardCharsets.UTF_8);
        localStorageService.store("race/gc-write.bin", 1L, new ByteArrayInputStream(oldBytes));
        ObjectMeta oldV1 = new ObjectMeta();
        oldV1.setObjectId("race/gc-write.bin");
        oldV1.setVersion(1L);
        oldV1.setSizeBytes((long) oldBytes.length);
        oldV1.setChecksumSha256(ChecksumUtil.sha256(oldBytes));
        oldV1.setDurabilityTier(DurabilityTier.STANDARD);
        oldV1.setTerm(1L);
        oldV1.setStatus(ObjectStatus.FAILED);
        oldV1.setCreatedAt(OffsetDateTime.now().minusHours(48));
        oldV1.normalizeCreatedAt();
        metadataIntegrityService.sign(oldV1);
        oldV1.markNew();
        objectMetaRepository.saveAndFlush(oldV1);

        Replica oldRep = new Replica();
        oldRep.setObjectId("race/gc-write.bin");
        oldRep.setVersion(1L);
        oldRep.setNodeId(SELF_ID);
        oldRep.setChecksumSha256(oldV1.getChecksumSha256());
        oldRep.setStatus(ReplicaStatus.HEALTHY);
        replicaRepository.saveAndFlush(oldRep);

        // Pause in-flight PUT for v2 right during replication while GC sweep runs concurrently
        CountDownLatch entered = new CountDownLatch(1);
        CountDownLatch release = new CountDownLatch(1);
        peerEnteredLatch.set(entered);
        peerReleaseLatch.set(release);

        byte[] newBytes = "live-active-v2-payload".getBytes(StandardCharsets.UTF_8);
        ExecutorService pool = Executors.newFixedThreadPool(2);
        try {
            Future<ResponseEntity<Map>> writeFuture = pool.submit(() -> restTemplate.exchange(
                    "/api/v1/objects?key=race/gc-write.bin",
                    HttpMethod.PUT,
                    new HttpEntity<>(newBytes, putHeaders()),
                    Map.class));

            assertTrue(entered.await(5, TimeUnit.SECONDS));

            Future<?> gcFuture = pool.submit(() -> {
                garbageCollector.sweep();
                garbageCollector.sweep();
            });
            gcFuture.get(10, TimeUnit.SECONDS);

            // In-flight v2 PENDING must still exist before commit
            ObjectMeta pendingV2 = objectMetaRepository.findById(new ObjectMetaId("race/gc-write.bin", 2L)).orElseThrow();
            assertEquals(ObjectStatus.PENDING, pendingV2.getStatus());

            release.countDown();
            ResponseEntity<Map> writeResp = writeFuture.get(10, TimeUnit.SECONDS);
            assertEquals(HttpStatus.CREATED, writeResp.getStatusCode());
        } finally {
            release.countDown();
            pool.shutdownNow();
        }

        // Old v1 was cleaned, new v2 is ACTIVE and readable
        assertTrue(objectMetaRepository.findById(new ObjectMetaId("race/gc-write.bin", 1L)).isEmpty());
        assertFalse(Files.exists(localStorageService.getFilePath("race/gc-write.bin", 1L)));

        ObjectMeta activeV2 = objectMetaRepository.findById(new ObjectMetaId("race/gc-write.bin", 2L)).orElseThrow();
        assertEquals(ObjectStatus.ACTIVE, activeV2.getStatus());
        assertTrue(Files.exists(localStorageService.getFilePath("race/gc-write.bin", 2L)));

        ResponseEntity<byte[]> readV2 = restTemplate.exchange(
                "/api/v1/objects?key=race/gc-write.bin",
                HttpMethod.GET,
                new HttpEntity<>(authHeaders()),
                byte[].class);
        assertEquals(HttpStatus.OK, readV2.getStatusCode());
        assertArrayEquals(newBytes, readV2.getBody());
    }

    @Test
    void replicateRetryAfterCommitIsRejectedWith409Conflict() {
        byte[] payload = "committed-immutable-payload".getBytes(StandardCharsets.UTF_8);
        String checksum = ChecksumUtil.sha256(payload);

        ResponseEntity<Map> putResp = restTemplate.exchange(
                "/api/v1/objects?key=retry/committed.bin",
                HttpMethod.PUT,
                new HttpEntity<>(payload, putHeaders()),
                Map.class);
        assertEquals(HttpStatus.CREATED, putResp.getStatusCode());

        ObjectMeta committed = objectMetaRepository.findById(new ObjectMetaId("retry/committed.bin", 1L)).orElseThrow();
        assertEquals(ObjectStatus.ACTIVE, committed.getStatus());

        HttpHeaders internalHeaders = new HttpHeaders();
        internalHeaders.set("X-Vault-Node-Secret", NODE_SECRET);
        internalHeaders.set("X-Vault-Checksum", checksum);
        internalHeaders.set("X-Vault-Version", "1");
        internalHeaders.set("X-Vault-Term", "1");
        internalHeaders.set("X-Vault-Object-Id", "retry/committed.bin");
        internalHeaders.setContentType(MediaType.APPLICATION_OCTET_STREAM);

        ResponseEntity<String> lateReplicate = restTemplate.exchange(
                "/internal/replicate",
                HttpMethod.POST,
                new HttpEntity<>(payload, internalHeaders),
                String.class);
        assertEquals(HttpStatus.CONFLICT, lateReplicate.getStatusCode(),
                "Late /internal/replicate retry after version commit must be rejected with 409 Conflict");
    }

    private HttpHeaders authHeaders() {
        HttpHeaders h = new HttpHeaders();
        h.set("X-API-Key", API_KEY);
        return h;
    }

    private HttpHeaders putHeaders() {
        HttpHeaders h = authHeaders();
        h.set("X-Vault-Durability", "STANDARD");
        h.setContentType(MediaType.APPLICATION_OCTET_STREAM);
        return h;
    }

    private void saveNode(UUID id, String addr) {
        Node n = new Node();
        n.setNodeId(id);
        n.setAddress(addr);
        n.setStatus(NodeStatus.UP);
        nodeRepository.saveAndFlush(n);
    }

    private void setLeaderState(UUID leaderId, long term, Timestamp expires) {
        jdbcTemplate.getJdbcTemplate().execute("DELETE FROM election_state");
        jdbcTemplate.update(
                "INSERT INTO election_state (id, current_term, leader_id, lease_expires, updated_at) " +
                        "VALUES (1, :term, :leader, :expires, CURRENT_TIMESTAMP)",
                new MapSqlParameterSource()
                        .addValue("term", term)
                        .addValue("leader", leaderId)
                        .addValue("expires", expires));
    }

    private static String extractQueryParam(String query, String name) {
        if (query == null) {
            return "";
        }
        for (String part : query.split("&")) {
            int eq = part.indexOf('=');
            if (eq > 0 && part.substring(0, eq).equals(name)) {
                return java.net.URLDecoder.decode(part.substring(eq + 1), StandardCharsets.UTF_8);
            }
        }
        return "";
    }
}
