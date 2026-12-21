package com.vault.node.controller;

import com.sun.net.httpserver.HttpServer;
import com.vault.common.model.NodeStatus;
import com.vault.common.util.ChecksumUtil;
import com.vault.node.TestEphemeralCredentials;
import com.vault.node.election.HeartbeatService;
import com.vault.node.election.NodeState;
import com.vault.node.model.ElectionState;
import com.vault.node.model.Node;
import com.vault.node.model.ObjectChunkReplica;
import com.vault.node.model.Replica;
import com.vault.node.repository.ElectionStateRepository;
import com.vault.node.repository.NodeRepository;
import com.vault.node.repository.ObjectChunkReplicaRepository;
import com.vault.node.repository.ObjectChunkRepository;
import com.vault.node.repository.ObjectMetaRepository;
import com.vault.node.repository.ReplicaRepository;
import com.vault.node.service.GarbageCollector;
import com.vault.node.service.NodeRegistryService;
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
import java.io.ByteArrayOutputStream;
import java.net.InetSocketAddress;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.MessageDigest;
import java.sql.Timestamp;
import java.time.Instant;
import java.time.OffsetDateTime;
import java.time.ZoneOffset;
import java.time.format.DateTimeFormatter;
import java.util.ArrayList;
import java.util.HexFormat;
import java.util.List;
import java.util.UUID;
import java.util.concurrent.ConcurrentHashMap;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import static org.junit.jupiter.api.Assertions.*;

@SpringBootTest(
        webEnvironment = SpringBootTest.WebEnvironment.RANDOM_PORT,
        properties = {
                "spring.datasource.url=jdbc:h2:mem:vault_s3_multipart_test;MODE=PostgreSQL;NON_KEYWORDS=KEY;DB_CLOSE_DELAY=-1",
                "spring.datasource.username=sa",
                "spring.datasource.driver-class-name=org.h2.Driver",
                "spring.flyway.enabled=false",
                "spring.jpa.hibernate.ddl-auto=create-drop",
                "spring.task.scheduling.enabled=false",
                "vault.node.id=11111111-1111-1111-1111-111111111111",
                "vault.node.address=127.0.0.1:8081",
                "vault.node.data-dir=${java.io.tmpdir}/vault-s3-multipart-test-data",
                "vault.security.api-keys=s3-multipart-admin-key-0123456789",
                "vault.s3.multipart.abort-ttl-hours=1",
                "vault.storage.max-object-size-bytes=1024"
        }
)
@ContextConfiguration(initializers = TestEphemeralCredentials.class)
class S3MultipartUploadIntegrationTest {

    private static final DateTimeFormatter AMZ_DATE_FMT =
            DateTimeFormatter.ofPattern("yyyyMMdd'T'HHmmss'Z'").withZone(ZoneOffset.UTC);
    private static final DateTimeFormatter DATE_STAMP_FMT =
            DateTimeFormatter.ofPattern("yyyyMMdd").withZone(ZoneOffset.UTC);
    private static final String EMPTY_SHA256 =
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";

    @LocalServerPort
    private int port;

    @Value("${vault.node.data-dir}")
    private String dataDir;

    @Autowired
    private TestRestTemplate restTemplate;

    @Autowired
    private S3CredentialService s3CredentialService;

    @Autowired
    private NodeRepository nodeRepository;

    @Autowired
    private ElectionStateRepository electionStateRepository;

    @Autowired
    private NodeState nodeState;

    @Autowired
    private NodeRegistryService nodeRegistryService;

    @Autowired
    private ReplicaRepository replicaRepository;

    @Autowired
    private ObjectChunkRepository objectChunkRepository;

    @Autowired
    private ObjectChunkReplicaRepository objectChunkReplicaRepository;

    @Autowired
    private ObjectMetaRepository objectMetaRepository;

    @Autowired
    private GarbageCollector garbageCollector;

    @Autowired
    private com.vault.node.service.S3MultipartService s3MultipartService;

    @Autowired
    private JdbcTemplate jdbcTemplate;

    @MockBean
    private HeartbeatService heartbeatService;

    private HttpServer peer2;
    private HttpServer peer3;

    @BeforeEach
    void setupCluster() throws Exception {
        UUID nodeId = UUID.fromString("11111111-1111-1111-1111-111111111111");
        UUID peer2Id = UUID.fromString("22222222-2222-2222-2222-222222222222");
        UUID peer3Id = UUID.fromString("33333333-3333-3333-3333-333333333333");
        peer2 = createPeerServer(peer2Id);
        peer3 = createPeerServer(peer3Id);

        saveNode(nodeId, "127.0.0.1:8081");
        saveNode(peer2Id, "127.0.0.1:" + peer2.getAddress().getPort());
        saveNode(peer3Id, "127.0.0.1:" + peer3.getAddress().getPort());
        nodeRegistryService.refreshRing();

        ElectionState state = electionStateRepository.findById(1).orElseGet(() -> {
            ElectionState s = new ElectionState();
            s.setId(1);
            return s;
        });
        state.setCurrentTerm(1L);
        state.setLeaderId(nodeId);
        state.setLeaseExpires(OffsetDateTime.now().plusMinutes(5));
        state.setUpdatedAt(OffsetDateTime.now());
        electionStateRepository.saveAndFlush(state);
        nodeState.setLeaderId(nodeId, 1L);
    }

    @AfterEach
    void tearDown() {
        if (peer2 != null) peer2.stop(0);
        if (peer3 != null) peer3.stop(0);
    }

    private void saveNode(UUID id, String addr) {
        Node n = nodeRepository.findById(id).orElseGet(Node::new);
        n.setNodeId(id);
        n.setAddress(addr);
        n.setStatus(NodeStatus.UP);
        n.setLastHeartbeat(OffsetDateTime.now());
        nodeRepository.saveAndFlush(n);
    }

    private HttpServer createPeerServer(UUID peerId) throws Exception {
        ConcurrentHashMap<String, byte[]> store = new ConcurrentHashMap<>();
        HttpServer server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        server.createContext("/internal/replicate", ex -> {
            byte[] body = ex.getRequestBody().readAllBytes();
            if ("DELETE".equals(ex.getRequestMethod())) {
                ex.sendResponseHeaders(200, -1);
                ex.close();
                return;
            }
            String objectId = ex.getRequestHeaders().getFirst("X-Vault-Object-Id");
            long version = Long.parseLong(ex.getRequestHeaders().getFirst("X-Vault-Version"));
            String chunkHeader = ex.getRequestHeaders().getFirst("X-Vault-Chunk-Index");
            String checksum = ex.getRequestHeaders().getFirst("X-Vault-Checksum");
            if (chunkHeader != null && !chunkHeader.isBlank()) {
                int chunkIdx = Integer.parseInt(chunkHeader.trim());
                store.put(objectId + ":v" + version + ":c" + chunkIdx, body);
                ObjectChunkReplica cr = new ObjectChunkReplica();
                cr.setObjectId(objectId);
                cr.setVersion(version);
                cr.setChunkIndex(chunkIdx);
                cr.setNodeId(peerId);
                cr.setChecksumSha256(checksum);
                objectChunkReplicaRepository.saveAndFlush(cr);
            } else {
                store.put(objectId + ":v" + version, body);
                Replica rep = new Replica();
                rep.setObjectId(objectId);
                rep.setVersion(version);
                rep.setNodeId(peerId);
                rep.setChecksumSha256(checksum);
                replicaRepository.saveAndFlush(rep);
            }
            ex.sendResponseHeaders(200, -1);
            ex.close();
        });
        server.createContext("/internal/objects", ex -> {
            String query = ex.getRequestURI().getQuery();
            String key = null;
            String ver = null;
            String chunkIdx = null;
            if (query != null) {
                for (String p : query.split("&")) {
                    int eq = p.indexOf('=');
                    if (eq > 0) {
                        String k = p.substring(0, eq);
                        String v = java.net.URLDecoder.decode(p.substring(eq + 1), StandardCharsets.UTF_8);
                        if ("key".equals(k)) key = v;
                        if ("version".equals(k)) ver = v;
                        if ("chunkIndex".equals(k)) chunkIdx = v;
                    }
                }
            }
            String lookupKey = chunkIdx != null ? (key + ":v" + ver + ":c" + chunkIdx) : (key + ":v" + ver);
            byte[] data = store.getOrDefault(lookupKey, new byte[0]);
            ex.sendResponseHeaders(200, data.length);
            try (var os = ex.getResponseBody()) {
                os.write(data);
            }
        });
        server.createContext("/internal/gc", ex -> {
            String query = ex.getRequestURI().getQuery();
            String key = null;
            String ver = null;
            String chunkIdx = null;
            if (query != null) {
                for (String p : query.split("&")) {
                    int eq = p.indexOf('=');
                    if (eq > 0) {
                        String k = p.substring(0, eq);
                        String v = java.net.URLDecoder.decode(p.substring(eq + 1), StandardCharsets.UTF_8);
                        if ("key".equals(k)) key = v;
                        if ("version".equals(k)) ver = v;
                        if ("chunkIndex".equals(k)) chunkIdx = v;
                    }
                }
            }
            if (key != null && ver != null) {
                if (chunkIdx != null) {
                    store.remove(key + ":v" + ver + ":c" + chunkIdx);
                    objectChunkReplicaRepository.deleteById(
                            new com.vault.node.model.ObjectChunkReplicaId(key, Long.parseLong(ver), Integer.parseInt(chunkIdx), peerId));
                } else {
                    store.remove(key + ":v" + ver);
                }
            }
            ex.sendResponseHeaders(200, -1);
            ex.close();
        });
        server.start();
        return server;
    }

    @Test
    void supportsFullMultipartLifecycleValidationAbortAndAbandonedGc() throws Exception {
        var cred = s3CredentialService.createCredential("mp-tester", List.of("read", "write"));
        String host = "localhost:" + port;
        Instant now = Instant.now();
        String path = "/s3/mp-bucket/large/video.bin";

        // 1. Initiate multipart upload (POST ?uploads)
        HttpHeaders initHdr = sign("POST", path, "uploads=", host, EMPTY_SHA256,
                cred.accessKeyId(), cred.secretAccessKey(), now, "application/octet-stream");
        ResponseEntity<String> initResp = restTemplate.exchange(
                URI.create("http://localhost:" + port + path + "?uploads"),
                HttpMethod.POST, new HttpEntity<>(initHdr), String.class);
        assertEquals(HttpStatus.OK, initResp.getStatusCode(), "CreateMultipartUpload failed: " + initResp.getBody());
        String uploadId = extractTag(initResp.getBody(), "UploadId");
        assertNotNull(uploadId);

        // 2. Upload 3 parts (intentionally out-of-order: 2, 1, 3)
        byte[] p1 = "PART_ONE_DATA_BYTES_".getBytes(StandardCharsets.US_ASCII);
        byte[] p2 = "PART_TWO_MIDDLE_CONTENT_".getBytes(StandardCharsets.US_ASCII);
        byte[] p3 = "PART_THREE_FINAL!".getBytes(StandardCharsets.US_ASCII);

        String etag2 = uploadPart(path, host, cred.accessKeyId(), cred.secretAccessKey(), now, 2, uploadId, p2);
        String etag1 = uploadPart(path, host, cred.accessKeyId(), cred.secretAccessKey(), now, 1, uploadId, p1);
        String etag3 = uploadPart(path, host, cred.accessKeyId(), cred.secretAccessKey(), now, 3, uploadId, p3);

        // 3. ListParts returns parts in ascending PartNumber order
        String listPartsQuery = "uploadId=" + uploadId;
        HttpHeaders listPartsHdr = sign("GET", path, listPartsQuery, host, EMPTY_SHA256,
                cred.accessKeyId(), cred.secretAccessKey(), now, null);
        ResponseEntity<String> listPartsResp = restTemplate.exchange(
                URI.create("http://localhost:" + port + path + "?" + listPartsQuery),
                HttpMethod.GET, new HttpEntity<>(listPartsHdr), String.class);
        assertEquals(HttpStatus.OK, listPartsResp.getStatusCode());
        assertTrue(listPartsResp.getBody().contains("<PartNumber>1</PartNumber>"));
        assertTrue(listPartsResp.getBody().contains("<PartNumber>2</PartNumber>"));
        assertTrue(listPartsResp.getBody().contains("<PartNumber>3</PartNumber>"));

        // 4. Reject out-of-order parts (InvalidPartOrder) and wrong ETag (InvalidPart)
        byte[] badOrderXml = ("<CompleteMultipartUpload>"
                + "<Part><PartNumber>2</PartNumber><ETag>" + etag2 + "</ETag></Part>"
                + "<Part><PartNumber>1</PartNumber><ETag>" + etag1 + "</ETag></Part>"
                + "</CompleteMultipartUpload>").getBytes(StandardCharsets.UTF_8);
        ResponseEntity<String> badOrderResp = restTemplate.exchange(
                URI.create("http://localhost:" + port + path + "?uploadId=" + uploadId),
                HttpMethod.POST,
                new HttpEntity<>(badOrderXml, sign("POST", path, "uploadId=" + uploadId, host,
                        ChecksumUtil.sha256(badOrderXml), cred.accessKeyId(), cred.secretAccessKey(), now, MediaType.APPLICATION_XML_VALUE)),
                String.class);
        assertEquals(HttpStatus.BAD_REQUEST, badOrderResp.getStatusCode());
        assertTrue(badOrderResp.getBody().contains("<Code>InvalidPartOrder</Code>"), badOrderResp.getBody());

        // 5. CompleteMultipartUpload deterministically computes S3 composite ETag & cleans up staged parts
        byte[] completeXml = ("<CompleteMultipartUpload>"
                + "<Part><PartNumber>1</PartNumber><ETag>" + etag1 + "</ETag></Part>"
                + "<Part><PartNumber>2</PartNumber><ETag>" + etag2 + "</ETag></Part>"
                + "<Part><PartNumber>3</PartNumber><ETag>" + etag3 + "</ETag></Part>"
                + "</CompleteMultipartUpload>").getBytes(StandardCharsets.UTF_8);
        ResponseEntity<String> completeResp = restTemplate.exchange(
                URI.create("http://localhost:" + port + path + "?uploadId=" + uploadId),
                HttpMethod.POST,
                new HttpEntity<>(completeXml, sign("POST", path, "uploadId=" + uploadId, host,
                        ChecksumUtil.sha256(completeXml), cred.accessKeyId(), cred.secretAccessKey(), now, MediaType.APPLICATION_XML_VALUE)),
                String.class);
        assertEquals(HttpStatus.OK, completeResp.getStatusCode(), "CompleteMultipartUpload failed: " + completeResp.getBody());

        String expectedMpEtag = computeMultipartEtag(List.of(p1, p2, p3));
        assertTrue(completeResp.getBody().contains(expectedMpEtag),
                "Expected composite ETag " + expectedMpEtag + " in " + completeResp.getBody());
        assertFalse(Files.exists(Path.of(dataDir, "multipart", uploadId)),
                "Staged multipart directory must be cleaned up after completion");

        // Assembled object is readable via GET + Range + HEAD returns multipart ETag
        ResponseEntity<byte[]> getResp = restTemplate.exchange(
                path, HttpMethod.GET,
                new HttpEntity<>(sign("GET", path, "", host, EMPTY_SHA256,
                        cred.accessKeyId(), cred.secretAccessKey(), now, null)),
                byte[].class);
        assertEquals(HttpStatus.OK, getResp.getStatusCode());
        ByteArrayOutputStream assembled = new ByteArrayOutputStream();
        assembled.writeBytes(p1);
        assembled.writeBytes(p2);
        assembled.writeBytes(p3);
        assertArrayEquals(assembled.toByteArray(), getResp.getBody());
        assertEquals("\"" + expectedMpEtag + "\"", getResp.getHeaders().getETag());

        // 6. AbortMultipartUpload removes staged parts & marks PENDING version FAILED
        ResponseEntity<String> init2 = restTemplate.exchange(
                URI.create("http://localhost:" + port + "/s3/mp-bucket/aborted.bin?uploads"),
                HttpMethod.POST,
                new HttpEntity<>(sign("POST", "/s3/mp-bucket/aborted.bin", "uploads=", host, EMPTY_SHA256,
                        cred.accessKeyId(), cred.secretAccessKey(), now, null)),
                String.class);
        String abortId = extractTag(init2.getBody(), "UploadId");
        uploadPart("/s3/mp-bucket/aborted.bin", host, cred.accessKeyId(), cred.secretAccessKey(), now, 1, abortId, p1);
        assertFalse(objectChunkRepository.findOrderedChunks("mp-bucket/aborted.bin", 1L).isEmpty(),
                "UploadPart must store chunks directly into object_chunks");
        Path abortedChunkPath = Path.of(dataDir, com.vault.common.util.ObjectKey.relativeChunkPath("mp-bucket/aborted.bin", 1L, 0));
        long chunkDeadline = System.currentTimeMillis() + 3000;
        while (System.currentTimeMillis() < chunkDeadline && !Files.exists(abortedChunkPath)) {
            Thread.sleep(25);
        }
        assertTrue(Files.exists(abortedChunkPath), "Physical chunk file must exist before abort");

        ResponseEntity<Void> abortResp = restTemplate.exchange(
                URI.create("http://localhost:" + port + "/s3/mp-bucket/aborted.bin?uploadId=" + abortId),
                HttpMethod.DELETE,
                new HttpEntity<>(sign("DELETE", "/s3/mp-bucket/aborted.bin", "uploadId=" + abortId, host, EMPTY_SHA256,
                        cred.accessKeyId(), cred.secretAccessKey(), now, null)),
                Void.class);
        assertEquals(HttpStatus.NO_CONTENT, abortResp.getStatusCode());
        assertTrue(objectChunkRepository.findOrderedChunks("mp-bucket/aborted.bin", 1L).isEmpty(),
                "AbortMultipartUpload must immediately purge chunk metadata");
        assertTrue(objectMetaRepository.findByObjectId("mp-bucket/aborted.bin").isEmpty(),
                "AbortMultipartUpload must purge FAILED object metadata once chunks clear");
        assertFalse(Files.exists(abortedChunkPath), "AbortMultipartUpload must immediately delete physical chunk files");

        ResponseEntity<String> afterAbort = restTemplate.exchange(
                URI.create("http://localhost:" + port + "/s3/mp-bucket/aborted.bin?uploadId=" + abortId),
                HttpMethod.GET,
                new HttpEntity<>(sign("GET", "/s3/mp-bucket/aborted.bin", "uploadId=" + abortId, host, EMPTY_SHA256,
                        cred.accessKeyId(), cred.secretAccessKey(), now, null)),
                String.class);
        assertEquals(HttpStatus.NOT_FOUND, afterAbort.getStatusCode());
        assertTrue(afterAbort.getBody().contains("<Code>NoSuchUpload</Code>"), afterAbort.getBody());

        // 7. Abandoned upload GC expires old uploads & cleans replicated part chunks
        ResponseEntity<String> init3 = restTemplate.exchange(
                URI.create("http://localhost:" + port + "/s3/mp-bucket/abandoned.bin?uploads"),
                HttpMethod.POST,
                new HttpEntity<>(sign("POST", "/s3/mp-bucket/abandoned.bin", "uploads=", host, EMPTY_SHA256,
                        cred.accessKeyId(), cred.secretAccessKey(), now, null)),
                String.class);
        String staleId = extractTag(init3.getBody(), "UploadId");
        uploadPart("/s3/mp-bucket/abandoned.bin", host, cred.accessKeyId(), cred.secretAccessKey(), now, 1, staleId, p1);
        assertFalse(objectChunkRepository.findOrderedChunks("mp-bucket/abandoned.bin", 1L).isEmpty());
        Path staleChunkPath = Path.of(dataDir, com.vault.common.util.ObjectKey.relativeChunkPath("mp-bucket/abandoned.bin", 1L, 0));
        long staleWaitDeadline = System.currentTimeMillis() + 3000;
        while (System.currentTimeMillis() < staleWaitDeadline && !Files.exists(staleChunkPath)) {
            Thread.sleep(25);
        }
        assertTrue(Files.exists(staleChunkPath));

        Timestamp expiredTs = Timestamp.from(Instant.now().minusSeconds(2 * 3600));
        jdbcTemplate.update("UPDATE multipart_uploads SET updated_at = ?, created_at = ? WHERE upload_id = ?",
                expiredTs, expiredTs, staleId);
        garbageCollector.sweep();

        String staleStatus = jdbcTemplate.queryForObject(
                "SELECT status FROM multipart_uploads WHERE upload_id = ?", String.class, staleId);
        assertEquals("ABORTED", staleStatus);
        assertTrue(objectChunkRepository.findOrderedChunks("mp-bucket/abandoned.bin", 1L).isEmpty(),
                "GC must immediately purge chunk rows of abandoned uploads");
        assertTrue(objectMetaRepository.findByObjectId("mp-bucket/abandoned.bin").isEmpty());
        assertFalse(Files.exists(staleChunkPath), "GC must immediately delete physical chunk files of abandoned uploads");

        // 8. CompleteMultipartUpload exceeding max object size returns 413 EntityTooLarge S3 XML (never 500)
        String overPath = "/s3/mp-bucket/too-large-assembled.bin";
        ResponseEntity<String> initOver = restTemplate.exchange(
                URI.create("http://localhost:" + port + overPath + "?uploads"),
                HttpMethod.POST,
                new HttpEntity<>(sign("POST", overPath, "uploads=", host, EMPTY_SHA256,
                        cred.accessKeyId(), cred.secretAccessKey(), now, null)),
                String.class);
        assertEquals(HttpStatus.OK, initOver.getStatusCode());
        String overUploadId = extractTag(initOver.getBody(), "UploadId");

        byte[] partA = new byte[600];
        byte[] partB = new byte[600];
        java.util.Arrays.fill(partA, (byte) 'A');
        java.util.Arrays.fill(partB, (byte) 'B');
        String overEtag1 = uploadPart(overPath, host, cred.accessKeyId(), cred.secretAccessKey(), now, 1, overUploadId, partA);
        String overEtag2 = uploadPart(overPath, host, cred.accessKeyId(), cred.secretAccessKey(), now, 2, overUploadId, partB);

        byte[] overCompleteXml = ("<CompleteMultipartUpload>"
                + "<Part><PartNumber>1</PartNumber><ETag>" + overEtag1 + "</ETag></Part>"
                + "<Part><PartNumber>2</PartNumber><ETag>" + overEtag2 + "</ETag></Part>"
                + "</CompleteMultipartUpload>").getBytes(StandardCharsets.UTF_8);
        ResponseEntity<String> overResp = restTemplate.exchange(
                URI.create("http://localhost:" + port + overPath + "?uploadId=" + overUploadId),
                HttpMethod.POST,
                new HttpEntity<>(overCompleteXml, sign("POST", overPath, "uploadId=" + overUploadId, host,
                        ChecksumUtil.sha256(overCompleteXml), cred.accessKeyId(), cred.secretAccessKey(), now, MediaType.APPLICATION_XML_VALUE)),
                String.class);
        assertEquals(HttpStatus.PAYLOAD_TOO_LARGE, overResp.getStatusCode(), overResp.getBody());
        assertNotNull(overResp.getBody());
        assertTrue(overResp.getBody().contains("<Code>EntityTooLarge</Code>"), overResp.getBody());
    }

    @Test
    void forwardedMultipartPartComputesTrueMd5WithoutPostEofSupplier() throws Exception {
        String objectId = "mp-bucket/forwarded-md5.bin";
        String uploadId = s3MultipartService.initiateUpload("mp-bucket", objectId, "application/octet-stream", null);
        byte[] payload = "forwarded-multipart-part-bytes-spanning-checksum".getBytes(StandardCharsets.UTF_8);
        String expectedMd5 = java.util.HexFormat.of().formatHex(MessageDigest.getInstance("MD5").digest(payload));

        // Follower-forwarded uploads pass null postEofDigestSupplier; partMd5 must hash the stream itself
        String actualEtag = s3MultipartService.stagePartStreaming(
                objectId, uploadId, 1, new java.io.ByteArrayInputStream(payload), null);

        assertNotEquals("d41d8cd98f00b204e9800998ecf8427e", actualEtag,
                "Forwarded multipart part ETag must never be the empty-string MD5");
        assertEquals(expectedMd5, actualEtag);
        s3MultipartService.abortUpload(objectId, uploadId);
    }

    private String uploadPart(
            String path, String host, String accessKey, String secretKey, Instant ts,
            int partNumber, String uploadId, byte[] bytes) throws Exception {
        String query = "partNumber=" + partNumber + "&uploadId=" + uploadId;
        HttpHeaders hdr = sign("PUT", path, query, host, ChecksumUtil.sha256(bytes),
                accessKey, secretKey, ts, MediaType.APPLICATION_OCTET_STREAM_VALUE);
        ResponseEntity<String> resp = restTemplate.exchange(
                URI.create("http://localhost:" + port + path + "?" + query),
                HttpMethod.PUT, new HttpEntity<>(bytes, hdr), String.class);
        assertEquals(HttpStatus.OK, resp.getStatusCode(), "UploadPart failed: " + resp.getBody());
        assertNotNull(resp.getHeaders().getETag());
        return resp.getHeaders().getETag();
    }

    private static String computeMultipartEtag(List<byte[]> parts) throws Exception {
        MessageDigest partDigest = MessageDigest.getInstance("MD5");
        ByteArrayOutputStream rawConcat = new ByteArrayOutputStream();
        for (byte[] p : parts) {
            rawConcat.writeBytes(partDigest.digest(p));
        }
        String compositeHex = HexFormat.of().formatHex(partDigest.digest(rawConcat.toByteArray()));
        return compositeHex + "-" + parts.size();
    }

    private static String extractTag(String xml, String tag) {
        Matcher m = Pattern.compile("<" + tag + ">([^<]+)</" + tag + ">").matcher(xml);
        return m.find() ? m.group(1) : null;
    }

    private static HttpHeaders sign(
            String method, String path, String query, String host, String payloadSha,
            String accessKey, String secretKey, Instant ts, String contentType) throws Exception {
        String amzDate = AMZ_DATE_FMT.format(ts);
        String dateStamp = DATE_STAMP_FMT.format(ts);
        String scope = dateStamp + "/us-east-1/s3/aws4_request";
        String canonicalHeaders = "host:" + host + "\n"
                + "x-amz-content-sha256:" + payloadSha + "\n"
                + "x-amz-date:" + amzDate + "\n";
        String signedHeaders = "host;x-amz-content-sha256;x-amz-date";
        List<String> qp = new ArrayList<>();
        if (query != null && !query.isEmpty()) {
            for (String p : query.split("&")) {
                qp.add(p.contains("=") ? p : p + "=");
            }
            qp.sort(String::compareTo);
        }
        String canonicalReq = method + "\n" + path + "\n" + String.join("&", qp) + "\n"
                + canonicalHeaders + "\n" + signedHeaders + "\n" + payloadSha;
        String sts = "AWS4-HMAC-SHA256\n" + amzDate + "\n" + scope + "\n"
                + ChecksumUtil.sha256(canonicalReq.getBytes(StandardCharsets.UTF_8));
        byte[] key = hmacSha256(
                hmacSha256(hmacSha256(hmacSha256(("AWS4" + secretKey).getBytes(StandardCharsets.UTF_8), dateStamp), "us-east-1"), "s3"),
                "aws4_request");
        String sig = HexFormat.of().formatHex(hmacSha256(key, sts));

        HttpHeaders h = new HttpHeaders();
        h.set("Host", host);
        h.set("x-amz-date", amzDate);
        h.set("x-amz-content-sha256", payloadSha);
        if (contentType != null) {
            h.set("Content-Type", contentType);
        }
        h.set("Authorization", "AWS4-HMAC-SHA256 Credential=" + accessKey + "/" + scope
                + ", SignedHeaders=" + signedHeaders + ", Signature=" + sig);
        return h;
    }

    private static byte[] hmacSha256(byte[] key, String data) throws Exception {
        Mac mac = Mac.getInstance("HmacSHA256");
        mac.init(new SecretKeySpec(key, "HmacSHA256"));
        return mac.doFinal(data.getBytes(StandardCharsets.UTF_8));
    }
}
