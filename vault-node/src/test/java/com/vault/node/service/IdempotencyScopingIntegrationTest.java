package com.vault.node.service;

import com.sun.net.httpserver.HttpServer;
import com.vault.common.model.NodeStatus;
import com.vault.common.util.ChecksumUtil;
import com.vault.node.TestEphemeralCredentials;
import com.vault.node.election.HeartbeatService;
import com.vault.node.election.NodeState;
import com.vault.node.model.Node;
import com.vault.node.repository.NodeRepository;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.mockito.Mockito;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.test.mock.mockito.MockBean;
import org.springframework.boot.test.mock.mockito.SpyBean;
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

import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.sql.Timestamp;
import java.time.Instant;
import java.util.Map;
import java.util.UUID;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;

import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.ArgumentMatchers.any;

@SpringBootTest(
        webEnvironment = SpringBootTest.WebEnvironment.RANDOM_PORT,
        properties = {
                "spring.datasource.url=jdbc:h2:mem:vault_idem_scope_test;MODE=PostgreSQL;NON_KEYWORDS=KEY;DB_CLOSE_DELAY=-1",
                "spring.datasource.username=sa",
                "spring.datasource.driver-class-name=org.h2.Driver",
                "spring.flyway.enabled=false",
                "spring.jpa.hibernate.ddl-auto=create-drop",
                "vault.node.id=11111111-1111-1111-1111-111111111111",
                "vault.node.address=127.0.0.1:8081",
                "vault.node.data-dir=${java.io.tmpdir}/vault-idem-scope-init",
                "vault.security.api-keys=tenant-key-alpha-123456,tenant-key-beta-123456",
                "vault.security.rate-limit-write-per-sec=100",
                "vault.security.rate-limit-read-per-sec=100",
                "vault.idempotency.lease-ms=300",
                "vault.replication.timeout-ms=3000"
        }
)
@ContextConfiguration(initializers = TestEphemeralCredentials.class)
class IdempotencyScopingIntegrationTest {

    private static final UUID SELF_ID = UUID.fromString("11111111-1111-1111-1111-111111111111");
    private static final UUID PEER_2_ID = UUID.fromString("22222222-2222-2222-2222-222222222222");
    private static final String KEY_ALPHA = "tenant-key-alpha-123456";
    private static final String KEY_BETA = "tenant-key-beta-123456";

    @TempDir
    Path tempDir;

    @Autowired private TestRestTemplate restTemplate;
    @Autowired private NodeRepository nodeRepository;
    @Autowired private NamedParameterJdbcTemplate jdbcTemplate;
    @Autowired private LocalStorageService localStorageService;
    @Autowired private NodeRegistryService nodeRegistryService;
    @Autowired private NodeState nodeState;
    @SpyBean private ObjectService objectService;
    @SpyBean private IdempotencyService idempotencyService;

    @MockBean private HeartbeatService heartbeatService;

    private HttpServer peer2;
    private volatile java.util.concurrent.CountDownLatch peerHoldLatch;

    @BeforeEach
    void setUp() throws Exception {
        ReflectionTestUtils.setField(localStorageService, "dataDirStr", tempDir.toString());
        localStorageService.init();

        peerHoldLatch = null;
        peer2 = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        peer2.createContext("/internal/replicate", ex -> {
            ex.getRequestBody().readAllBytes();
            java.util.concurrent.CountDownLatch hold = peerHoldLatch;
            if (hold != null) {
                try {
                    hold.await(5, TimeUnit.SECONDS);
                } catch (InterruptedException ignored) {
                    Thread.currentThread().interrupt();
                }
            }
            ex.sendResponseHeaders(200, -1);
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

        long baseTerm = Math.max(1L, nodeState.getCurrentTerm());
        jdbcTemplate.update(
                "INSERT INTO election_state (id, current_term, leader_id, lease_expires, updated_at) " +
                        "VALUES (1, :term, :leader, :expires, CURRENT_TIMESTAMP)",
                new MapSqlParameterSource()
                        .addValue("term", baseTerm)
                        .addValue("leader", SELF_ID)
                        .addValue("expires", Timestamp.from(Instant.now().plusSeconds(60))));
        nodeState.setLeaderId(SELF_ID, baseTerm);
    }

    @AfterEach
    void tearDown() {
        if (peerHoldLatch != null) {
            peerHoldLatch.countDown();
            peerHoldLatch = null;
        }
        Mockito.reset(objectService, idempotencyService);
        if (peer2 != null) {
            peer2.stop(0);
        }
    }

    @Test
    void sameIdempotencyKeyWithDifferentPayloadOrPathReturns422() {
        byte[] body1 = "payload-one".getBytes(StandardCharsets.UTF_8);
        byte[] body2 = "payload-two-modified".getBytes(StandardCharsets.UTF_8);

        HttpHeaders headers = headers(KEY_ALPHA, "client-key-mismatch-1");

        ResponseEntity<Map> first = restTemplate.exchange(
                "/api/v1/objects?key=scope/fileA.txt",
                HttpMethod.PUT,
                new HttpEntity<>(body1, headers),
                Map.class);
        assertEquals(HttpStatus.CREATED, first.getStatusCode());

        // Exact retry -> 201 replay
        ResponseEntity<Map> replay = restTemplate.exchange(
                "/api/v1/objects?key=scope/fileA.txt",
                HttpMethod.PUT,
                new HttpEntity<>(body1, headers),
                Map.class);
        assertEquals(HttpStatus.CREATED, replay.getStatusCode());
        assertEquals("true", replay.getHeaders().getFirst("X-Idempotency-Replayed"));

        // Same key + different body -> 422
        ResponseEntity<Map> diffBody = restTemplate.exchange(
                "/api/v1/objects?key=scope/fileA.txt",
                HttpMethod.PUT,
                new HttpEntity<>(body2, headers),
                Map.class);
        assertEquals(422, diffBody.getStatusCode().value(),
                "Reusing X-Idempotency-Key with a different payload must return 422");

        // Same key + same body + different path -> 422
        ResponseEntity<Map> diffPath = restTemplate.exchange(
                "/api/v1/objects?key=scope/fileB.txt",
                HttpMethod.PUT,
                new HttpEntity<>(body1, headers),
                Map.class);
        assertEquals(422, diffPath.getStatusCode().value(),
                "Reusing X-Idempotency-Key on a different object path must return 422");
    }

    @Test
    void differentApiKeysDoNotShareOrCollideOnSameClientIdempotencyKey() {
        byte[] alphaBody = "alpha-tenant-data".getBytes(StandardCharsets.UTF_8);
        byte[] betaBody = "beta-tenant-data".getBytes(StandardCharsets.UTF_8);
        String sharedClientKey = "shared-client-key-42";

        ResponseEntity<Map> alphaResp = restTemplate.exchange(
                "/api/v1/objects?key=tenants/doc.txt",
                HttpMethod.PUT,
                new HttpEntity<>(alphaBody, headers(KEY_ALPHA, sharedClientKey)),
                Map.class);
        assertEquals(HttpStatus.CREATED, alphaResp.getStatusCode());
        assertEquals(ChecksumUtil.sha256(alphaBody), alphaResp.getBody().get("checksum"));

        ResponseEntity<Map> betaResp = restTemplate.exchange(
                "/api/v1/objects?key=tenants/doc.txt",
                HttpMethod.PUT,
                new HttpEntity<>(betaBody, headers(KEY_BETA, sharedClientKey)),
                Map.class);
        assertEquals(HttpStatus.CREATED, betaResp.getStatusCode(),
                "Different API key with same client X-Idempotency-Key must be scoped separately, not replay or 422");
        assertNull(betaResp.getHeaders().getFirst("X-Idempotency-Replayed"));
        assertEquals(ChecksumUtil.sha256(betaBody), betaResp.getBody().get("checksum"));
    }

    @Test
    void activeUploadRefreshesLeasePastTtlAndBlocksDuplicateTakeover() throws Exception {
        byte[] slowBody = "slow-upload-bytes".getBytes(StandardCharsets.UTF_8);
        CountDownLatch uploadEntered = new CountDownLatch(1);
        CountDownLatch allowUploadFinish = new CountDownLatch(1);

        Mockito.doAnswer(inv -> {
            uploadEntered.countDown();
            assertTrue(allowUploadFinish.await(5, TimeUnit.SECONDS));
            return inv.callRealMethod();
        }).when(objectService).put(any(), any(), any());

        ExecutorService pool = Executors.newSingleThreadExecutor();
        try {
            Future<ResponseEntity<Map>> slowUpload = pool.submit(() -> restTemplate.exchange(
                    "/api/v1/objects?key=lease/slow.bin",
                    HttpMethod.PUT,
                    new HttpEntity<>(slowBody, headers(KEY_ALPHA, "slow-lease-key-1")),
                    Map.class));

            assertTrue(uploadEntered.await(5, TimeUnit.SECONDS));
            // Wait longer than configured lease-ms (300ms) while upload is actively refreshing its lease
            Thread.sleep(550L);

            ResponseEntity<Map> duplicate = restTemplate.exchange(
                    "/api/v1/objects?key=lease/slow.bin",
                    HttpMethod.PUT,
                    new HttpEntity<>(slowBody, headers(KEY_ALPHA, "slow-lease-key-1")),
                    Map.class);
            assertEquals(HttpStatus.CONFLICT, duplicate.getStatusCode(),
                    "Refreshed lease must prevent stale takeover while upload is still active");

            allowUploadFinish.countDown();
            ResponseEntity<Map> firstResult = slowUpload.get(5, TimeUnit.SECONDS);
            assertEquals(HttpStatus.CREATED, firstResult.getStatusCode());
        } finally {
            allowUploadFinish.countDown();
            pool.shutdownNow();
        }
    }

    @Test
    void abandonedInProgressLeaseIsReclaimedOnceLeaseExpiresAndFingerprintStored() {
        byte[] body = "reclaimed-after-crash".getBytes(StandardCharsets.UTF_8);
        String apiKeyId = ChecksumUtil.sha256(KEY_ALPHA.getBytes(StandardCharsets.UTF_8));
        String rawKey = "crashed-upload-key";
        String scopedKey = ChecksumUtil.sha256((apiKeyId + "|" + rawKey).getBytes(StandardCharsets.UTF_8));
        String expectedFp = ChecksumUtil.sha256((apiKeyId + "|PUT|/api/v1/objects?key=lease/reclaim.bin|"
                + ChecksumUtil.sha256(body)).getBytes(StandardCharsets.UTF_8));

        jdbcTemplate.update(
                """
                INSERT INTO idempotency_keys (key, status, fingerprint, owner_token, lease_expires_at, created_at, expires_at)
                VALUES (:key, 'IN_PROGRESS', :fp, 'dead-owner', :leaseExp, :created, :exp)
                """,
                new MapSqlParameterSource()
                        .addValue("key", scopedKey)
                        .addValue("fp", expectedFp)
                        .addValue("leaseExp", Timestamp.from(Instant.now().minusSeconds(5)))
                        .addValue("created", Timestamp.from(Instant.now().minusSeconds(6)))
                        .addValue("exp", Timestamp.from(Instant.now().plusSeconds(3600))));

        ResponseEntity<Map> reclaimed = restTemplate.exchange(
                "/api/v1/objects?key=lease/reclaim.bin",
                HttpMethod.PUT,
                new HttpEntity<>(body, headers(KEY_ALPHA, rawKey)),
                Map.class);
        assertEquals(HttpStatus.CREATED, reclaimed.getStatusCode());

        String storedFp = jdbcTemplate.queryForObject(
                "SELECT fingerprint FROM idempotency_keys WHERE key = :key",
                new MapSqlParameterSource("key", scopedKey),
                String.class);
        assertEquals(expectedFp, storedFp, "Stored fingerprint in idempotency_keys must match scoped request hash");
    }

    @Test
    void newLeaderTermImmediatelyReclaimsUnexpiredClaimHeldBySupersededTerm() {
        byte[] body = "failover-payload-bytes".getBytes(StandardCharsets.UTF_8);
        byte[] otherBody = "different-failover-bytes".getBytes(StandardCharsets.UTF_8);
        String apiKeyId = ChecksumUtil.sha256(KEY_ALPHA.getBytes(StandardCharsets.UTF_8));
        String rawKey = "failover-idem-key-1";
        String scopedKey = ChecksumUtil.sha256((apiKeyId + "|" + rawKey).getBytes(StandardCharsets.UTF_8));
        String expectedFp = ChecksumUtil.sha256((apiKeyId + "|PUT|/api/v1/objects?key=lease/failover.bin|"
                + ChecksumUtil.sha256(body)).getBytes(StandardCharsets.UTF_8));

        long oldTerm = Math.max(1L, nodeState.getCurrentTerm());
        long newTerm = oldTerm + 1L;

        // Dead prior-term leader holds an unexpired IN_PROGRESS lease (+50s)
        jdbcTemplate.update(
                """
                INSERT INTO idempotency_keys (key, status, fingerprint, owner_token, lease_expires_at, created_at, expires_at)
                VALUES (:key, 'IN_PROGRESS', :fp, :ownerToken, :leaseExp, :created, :exp)
                """,
                new MapSqlParameterSource()
                        .addValue("key", scopedKey)
                        .addValue("fp", expectedFp)
                        .addValue("ownerToken", "t" + oldTerm + ":dead-leader-token")
                        .addValue("leaseExp", Timestamp.from(Instant.now().plusSeconds(50)))
                        .addValue("created", Timestamp.from(Instant.now()))
                        .addValue("exp", Timestamp.from(Instant.now().plusSeconds(3600))));

        // Failover advances cluster election to newTerm
        jdbcTemplate.update("UPDATE election_state SET current_term = :term, leader_id = :leader WHERE id = 1",
                new MapSqlParameterSource()
                        .addValue("term", newTerm)
                        .addValue("leader", SELF_ID));
        nodeState.setLeaderId(SELF_ID, newTerm);

        // Retry with same X-Idempotency-Key and same body must be reclaimed immediately in Term 2
        ResponseEntity<Map> reclaimed = restTemplate.exchange(
                "/api/v1/objects?key=lease/failover.bin",
                HttpMethod.PUT,
                new HttpEntity<>(body, headers(KEY_ALPHA, rawKey)),
                Map.class);
        assertEquals(HttpStatus.CREATED, reclaimed.getStatusCode(),
                "New leader term must immediately reclaim superseded term's IN_PROGRESS claim instead of returning 409");

        // Same key with different body still returns 422
        ResponseEntity<Map> mismatch = restTemplate.exchange(
                "/api/v1/objects?key=lease/failover.bin",
                HttpMethod.PUT,
                new HttpEntity<>(otherBody, headers(KEY_ALPHA, rawKey)),
                Map.class);
        assertEquals(422, mismatch.getStatusCode().value());

        // Exact retry now replays cached 201
        ResponseEntity<Map> replay = restTemplate.exchange(
                "/api/v1/objects?key=lease/failover.bin",
                HttpMethod.PUT,
                new HttpEntity<>(body, headers(KEY_ALPHA, rawKey)),
                Map.class);
        assertEquals(HttpStatus.CREATED, replay.getStatusCode());
        assertEquals("true", replay.getHeaders().getFirst("X-Idempotency-Replayed"));
    }

    @Test
    void killLeaderBetweenCommitAndCompleteKeyReplaysCommitted201WithoutDuplicateVersion() {
        byte[] v1Body = "initial-v1-content".getBytes(StandardCharsets.UTF_8);
        byte[] v2Body = "committed-v2-before-kill".getBytes(StandardCharsets.UTF_8);
        String apiKeyId = ChecksumUtil.sha256(KEY_ALPHA.getBytes(StandardCharsets.UTF_8));
        String killKey = "kill-between-commit-and-complete";
        String scopedKillKey = ChecksumUtil.sha256((apiKeyId + "|" + killKey).getBytes(StandardCharsets.UTF_8));

        // 1. Seed existing v1 ACTIVE version
        ResponseEntity<Map> v1Resp = restTemplate.exchange(
                "/api/v1/objects?key=lease/commit-kill.bin",
                HttpMethod.PUT,
                new HttpEntity<>(v1Body, headers(KEY_ALPHA, "seed-v1-key")),
                Map.class);
        assertEquals(HttpStatus.CREATED, v1Resp.getStatusCode());

        // 2. Simulate SIGKILL after commitVersion(v2) commits ACTIVE, right before completeKey() persists DONE
        Mockito.doNothing().when(idempotencyService)
                .completeKey(Mockito.eq(scopedKillKey), any(), Mockito.anyInt(), any());

        ResponseEntity<Map> interruptedWrite = restTemplate.exchange(
                "/api/v1/objects?key=lease/commit-kill.bin",
                HttpMethod.PUT,
                new HttpEntity<>(v2Body, headers(KEY_ALPHA, killKey)),
                Map.class);
        assertEquals(HttpStatus.CREATED, interruptedWrite.getStatusCode());

        // Restore real completeKey behavior for the new leader after failover
        Mockito.reset(idempotencyService);

        String preRetryStatus = jdbcTemplate.queryForObject(
                "SELECT status FROM idempotency_keys WHERE key = :key",
                new MapSqlParameterSource("key", scopedKillKey),
                String.class);
        assertEquals("IN_PROGRESS", preRetryStatus);

        // 3. Advance cluster election to next term (simulating new leader after old leader died)
        long newTerm = Math.max(1L, nodeState.getCurrentTerm()) + 1L;
        jdbcTemplate.update("UPDATE election_state SET current_term = :term, leader_id = :leader WHERE id = 1",
                new MapSqlParameterSource()
                        .addValue("term", newTerm)
                        .addValue("leader", SELF_ID));
        nodeState.setLeaderId(SELF_ID, newTerm);

        // 4. Retry with same X-Idempotency-Key -> must detect existing v2 ACTIVE and replay 201 without creating v3
        ResponseEntity<Map> retryResp = restTemplate.exchange(
                "/api/v1/objects?key=lease/commit-kill.bin",
                HttpMethod.PUT,
                new HttpEntity<>(v2Body, headers(KEY_ALPHA, killKey)),
                Map.class);
        assertEquals(HttpStatus.CREATED, retryResp.getStatusCode());
        assertEquals("true", retryResp.getHeaders().getFirst("X-Idempotency-Replayed"));
        assertEquals(interruptedWrite.getBody(), retryResp.getBody(),
                "Reclaimed replay must return identical JSON body without creating a duplicate version");

        Integer totalVersions = jdbcTemplate.queryForObject(
                "SELECT COUNT(*) FROM objects WHERE object_id = 'lease/commit-kill.bin'",
                new MapSqlParameterSource(),
                Integer.class);
        assertEquals(2, totalVersions, "Must have strictly 1 new version (v1 + v2), never a duplicate v3");

        String postRetryStatus = jdbcTemplate.queryForObject(
                "SELECT status FROM idempotency_keys WHERE key = :key",
                new MapSqlParameterSource("key", scopedKillKey),
                String.class);
        assertEquals("DONE", postRetryStatus);
    }

    @Test
    void failedLeaseRefreshAbortsUploadAndReleasesClaim() {
        byte[] body = "aborted-refresh-payload".getBytes(StandardCharsets.UTF_8);
        String apiKeyId = ChecksumUtil.sha256(KEY_ALPHA.getBytes(StandardCharsets.UTF_8));
        String rawKey = "refresh-fail-key-1";
        String scopedKey = ChecksumUtil.sha256((apiKeyId + "|" + rawKey).getBytes(StandardCharsets.UTF_8));

        // Hold peer replication open until test releases or timeout expires, and force refreshLease() to fail
        peerHoldLatch = new java.util.concurrent.CountDownLatch(1);
        Mockito.doReturn(false).when(idempotencyService).refreshLease(Mockito.eq(scopedKey), any());

        try {
            ResponseEntity<Map> aborted = restTemplate.exchange(
                    "/api/v1/objects?key=lease/refresh-fail.bin",
                    HttpMethod.PUT,
                    new HttpEntity<>(body, headers(KEY_ALPHA, rawKey)),
                    Map.class);
            assertEquals(HttpStatus.CONFLICT, aborted.getStatusCode(),
                    "Failed lease refresh must abort the in-flight upload with 409 CONFLICT");
        } finally {
            if (peerHoldLatch != null) {
                peerHoldLatch.countDown();
                peerHoldLatch = null;
            }
            Mockito.reset(idempotencyService);
        }

        Integer activeCount = jdbcTemplate.queryForObject(
                "SELECT COUNT(*) FROM objects WHERE object_id = 'lease/refresh-fail.bin' AND status = 'ACTIVE'",
                new MapSqlParameterSource(),
                Integer.class);
        assertEquals(0, activeCount, "Aborted upload must not leave an ACTIVE object version");

        Integer remainingClaims = jdbcTemplate.queryForObject(
                "SELECT COUNT(*) FROM idempotency_keys WHERE key = :key",
                new MapSqlParameterSource("key", scopedKey),
                Integer.class);
        assertEquals(0, remainingClaims, "Aborted upload must release its IN_PROGRESS idempotency claim");

        // Subsequent clean retry with the same key must succeed
        ResponseEntity<Map> retryOk = restTemplate.exchange(
                "/api/v1/objects?key=lease/refresh-fail.bin",
                HttpMethod.PUT,
                new HttpEntity<>(body, headers(KEY_ALPHA, rawKey)),
                Map.class);
        assertEquals(HttpStatus.CREATED, retryOk.getStatusCode());
    }

    private static HttpHeaders headers(String apiKey, String idemKey) {
        HttpHeaders h = new HttpHeaders();
        h.set("X-API-Key", apiKey);
        h.set("X-Idempotency-Key", idemKey);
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
}
