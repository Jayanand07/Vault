package com.vault.node.security;

import com.sun.net.httpserver.HttpServer;
import com.vault.common.model.NodeStatus;
import com.vault.common.util.ChecksumUtil;
import com.vault.node.TestEphemeralCredentials;
import com.vault.node.election.HeartbeatService;
import com.vault.node.election.NodeState;
import com.vault.node.model.ElectionState;
import com.vault.node.model.Node;
import com.vault.node.model.Replica;
import com.vault.node.repository.ElectionStateRepository;
import com.vault.node.repository.NodeRepository;
import com.vault.node.repository.ReplicaRepository;
import com.vault.node.service.NodeRegistryService;
import com.vault.node.service.S3CredentialService;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.test.mock.mockito.MockBean;
import org.springframework.boot.test.web.client.TestRestTemplate;
import org.springframework.boot.test.web.server.LocalServerPort;
import org.springframework.http.HttpEntity;
import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpMethod;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.test.context.ContextConfiguration;

import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;
import java.net.InetSocketAddress;
import java.net.URI;
import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.time.OffsetDateTime;
import java.time.ZoneOffset;
import java.time.format.DateTimeFormatter;
import java.util.HexFormat;
import java.util.List;
import java.util.Map;
import java.util.UUID;

import static org.junit.jupiter.api.Assertions.*;

@SpringBootTest(
        webEnvironment = SpringBootTest.WebEnvironment.RANDOM_PORT,
        properties = {
                "spring.datasource.url=jdbc:h2:mem:vault_s3_sigv4_test;MODE=PostgreSQL;NON_KEYWORDS=KEY;DB_CLOSE_DELAY=-1",
                "spring.datasource.username=sa",
                "spring.datasource.driver-class-name=org.h2.Driver",
                "spring.flyway.enabled=false",
                "spring.jpa.hibernate.ddl-auto=create-drop",
                "spring.task.scheduling.enabled=false",
                "vault.node.id=11111111-1111-1111-1111-111111111111",
                "vault.node.address=127.0.0.1:8081",
                "vault.node.data-dir=${java.io.tmpdir}/vault-s3-sigv4-test-data",
                "vault.security.api-keys=sigv4-test-admin-key-0123456789abcdef",
                "vault.durability-tiers.standard.n=1",
                "vault.durability-tiers.standard.w=1",
                "vault.durability-tiers.standard.r=1"
        }
)
@ContextConfiguration(initializers = TestEphemeralCredentials.class)
class S3SigV4AuthIntegrationTest {

    private static final DateTimeFormatter AMZ_DATE_FMT =
            DateTimeFormatter.ofPattern("yyyyMMdd'T'HHmmss'Z'").withZone(ZoneOffset.UTC);
    private static final DateTimeFormatter DATE_STAMP_FMT =
            DateTimeFormatter.ofPattern("yyyyMMdd").withZone(ZoneOffset.UTC);

    @LocalServerPort
    private int port;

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

    @MockBean
    private HeartbeatService heartbeatService;

    private HttpServer peer2;
    private HttpServer peer3;

    @BeforeEach
    void initSingleLeaderCluster() throws Exception {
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
        Node node = nodeRepository.findById(id).orElseGet(Node::new);
        node.setNodeId(id);
        node.setAddress(addr);
        node.setStatus(NodeStatus.UP);
        node.setLastHeartbeat(OffsetDateTime.now());
        nodeRepository.saveAndFlush(node);
    }

    private HttpServer createPeerServer(UUID peerId) throws Exception {
        java.util.concurrent.atomic.AtomicReference<byte[]> stored =
                new java.util.concurrent.atomic.AtomicReference<>(new byte[0]);
        HttpServer server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        server.createContext("/internal/replicate", ex -> {
            stored.set(ex.getRequestBody().readAllBytes());
            String objectId = ex.getRequestHeaders().getFirst("X-Vault-Object-Id");
            long version = Long.parseLong(ex.getRequestHeaders().getFirst("X-Vault-Version"));
            String checksum = ex.getRequestHeaders().getFirst("X-Vault-Checksum");
            Replica rep = new Replica();
            rep.setObjectId(objectId);
            rep.setVersion(version);
            rep.setNodeId(peerId);
            rep.setChecksumSha256(checksum);
            replicaRepository.saveAndFlush(rep);
            ex.sendResponseHeaders(200, -1);
            ex.close();
        });
        server.createContext("/internal/objects", ex -> {
            byte[] data = stored.get();
            ex.sendResponseHeaders(200, data.length);
            try (var os = ex.getResponseBody()) {
                os.write(data);
            }
        });
        server.start();
        return server;
    }

    @Test
    void legacyApiKeyIsRejectedOnS3ByDefaultAndSigV4HeaderAndPresignedWork() throws Exception {
        // 1. Legacy X-API-Key must be rejected on /s3 when vault.s3.legacy-api-key-auth defaults to false
        HttpHeaders legacyHeaders = new HttpHeaders();
        legacyHeaders.set("X-API-Key", "sigv4-test-admin-key-0123456789abcdef");
        ResponseEntity<String> legacyResp = restTemplate.exchange(
                "/s3/test-bucket/hello.txt",
                HttpMethod.GET,
                new HttpEntity<>(legacyHeaders),
                String.class);
        assertEquals(HttpStatus.FORBIDDEN, legacyResp.getStatusCode(),
                "X-API-Key on /s3 must be rejected by default when legacy-api-key-auth=false");
        assertTrue(legacyResp.getBody().contains("<Code>AccessDenied</Code>"), legacyResp.getBody());

        // 2. Provision an S3 read/write credential and a read-only S3 credential
        var rwCred = s3CredentialService.createCredential("rw-s3", List.of("read", "write"));
        var roCred = s3CredentialService.createCredential("ro-s3", List.of("read"));

        byte[] payload = "sigv4-verified-object-payload".getBytes(StandardCharsets.UTF_8);
        String payloadSha = ChecksumUtil.sha256(payload);
        String path = "/s3/sigv4-bucket/folder/hello.txt";
        String hostHeader = "localhost:" + port;
        Instant now = Instant.now();

        // 3. Read-only S3 credential is denied on PUT with 403 AccessDenied XML
        HttpHeaders roPutHeaders = signHeaderRequest(
                "PUT", path, "", hostHeader, payloadSha, roCred.accessKeyId(), roCred.secretAccessKey(), "us-east-1", now);
        ResponseEntity<String> roPutResp = restTemplate.exchange(
                path, HttpMethod.PUT, new HttpEntity<>(payload, roPutHeaders), String.class);
        assertEquals(HttpStatus.FORBIDDEN, roPutResp.getStatusCode());
        assertTrue(roPutResp.getBody().contains("<Code>AccessDenied</Code>"), roPutResp.getBody());

        // 4. Read/write S3 credential succeeds on SigV4 PUT
        HttpHeaders rwPutHeaders = signHeaderRequest(
                "PUT", path, "", hostHeader, payloadSha, rwCred.accessKeyId(), rwCred.secretAccessKey(), "us-east-1", now);
        ResponseEntity<String> rwPutResp = restTemplate.exchange(
                path, HttpMethod.PUT, new HttpEntity<>(payload, rwPutHeaders), String.class);
        assertEquals(HttpStatus.OK, rwPutResp.getStatusCode(), "SigV4 PUT must succeed: " + rwPutResp.getBody());

        // 5. Wrong secret -> 403 SignatureDoesNotMatch XML
        HttpHeaders badSigHeaders = signHeaderRequest(
                "GET", path, "", hostHeader, ChecksumUtil.sha256(new byte[0]),
                rwCred.accessKeyId(), "wrong-secret-0123456789abcdef0123456789", "us-east-1", now);
        ResponseEntity<String> badSigResp = restTemplate.exchange(
                path, HttpMethod.GET, new HttpEntity<>(badSigHeaders), String.class);
        assertEquals(HttpStatus.FORBIDDEN, badSigResp.getStatusCode());
        assertTrue(badSigResp.getBody().contains("<Code>SignatureDoesNotMatch</Code>"), badSigResp.getBody());

        // 6. Clock skew > 15 min -> 403 RequestTimeTooSkewed XML
        Instant skewed = now.minusSeconds(16 * 60);
        HttpHeaders skewedHeaders = signHeaderRequest(
                "GET", path, "", hostHeader, ChecksumUtil.sha256(new byte[0]),
                rwCred.accessKeyId(), rwCred.secretAccessKey(), "us-east-1", skewed);
        ResponseEntity<String> skewedResp = restTemplate.exchange(
                path, HttpMethod.GET, new HttpEntity<>(skewedHeaders), String.class);
        assertEquals(HttpStatus.FORBIDDEN, skewedResp.getStatusCode());
        assertTrue(skewedResp.getBody().contains("<Code>RequestTimeTooSkewed</Code>"), skewedResp.getBody());

        // 7. Unknown access key -> 403 InvalidAccessKeyId XML
        HttpHeaders unknownHeaders = signHeaderRequest(
                "GET", path, "", hostHeader, ChecksumUtil.sha256(new byte[0]),
                "VLTUNKNOWNKEY0000000", rwCred.secretAccessKey(), "us-east-1", now);
        ResponseEntity<String> unknownResp = restTemplate.exchange(
                path, HttpMethod.GET, new HttpEntity<>(unknownHeaders), String.class);
        assertEquals(HttpStatus.FORBIDDEN, unknownResp.getStatusCode());
        assertTrue(unknownResp.getBody().contains("<Code>InvalidAccessKeyId</Code>"), unknownResp.getBody());

        // 8. Presigned URL GET succeeds without Authorization header
        URI presignedGet = buildPresignedUrl(
                port, "GET", path, roCred.accessKeyId(), roCred.secretAccessKey(), "us-east-1", now, 300);
        ResponseEntity<byte[]> presignedResp = restTemplate.exchange(
                presignedGet, HttpMethod.GET, HttpEntity.EMPTY, byte[].class);
        assertEquals(HttpStatus.OK, presignedResp.getStatusCode());
        assertArrayEquals(payload, presignedResp.getBody());

        // 9. Immediate revocation invalidates subsequent SigV4 requests
        assertTrue(s3CredentialService.revokeCredential(roCred.accessKeyId()));
        ResponseEntity<String> revokedResp = restTemplate.exchange(
                presignedGet, HttpMethod.GET, HttpEntity.EMPTY, String.class);
        assertEquals(HttpStatus.FORBIDDEN, revokedResp.getStatusCode());
        assertTrue(revokedResp.getBody().contains("<Code>InvalidAccessKeyId</Code>"), revokedResp.getBody());
    }

    private static HttpHeaders signHeaderRequest(
            String method,
            String canonicalUri,
            String canonicalQuery,
            String hostHeader,
            String payloadSha256,
            String accessKey,
            String secretKey,
            String region,
            Instant timestamp) throws Exception {
        String amzDate = AMZ_DATE_FMT.format(timestamp);
        String dateStamp = DATE_STAMP_FMT.format(timestamp);
        String scope = dateStamp + "/" + region + "/s3/aws4_request";

        String canonicalHeaders = "host:" + hostHeader + "\n"
                + "x-amz-content-sha256:" + payloadSha256 + "\n"
                + "x-amz-date:" + amzDate + "\n";
        String signedHeaders = "host;x-amz-content-sha256;x-amz-date";

        String canonicalRequest = method + "\n"
                + canonicalUri + "\n"
                + canonicalQuery + "\n"
                + canonicalHeaders + "\n"
                + signedHeaders + "\n"
                + payloadSha256;

        String stringToSign = "AWS4-HMAC-SHA256\n"
                + amzDate + "\n"
                + scope + "\n"
                + ChecksumUtil.sha256(canonicalRequest.getBytes(StandardCharsets.UTF_8));

        byte[] signingKey = deriveSigningKey(secretKey, dateStamp, region, "s3");
        String signature = HexFormat.of().formatHex(hmacSha256(signingKey, stringToSign));

        HttpHeaders headers = new HttpHeaders();
        headers.set("Host", hostHeader);
        headers.set("x-amz-date", amzDate);
        headers.set("x-amz-content-sha256", payloadSha256);
        headers.set("Authorization",
                "AWS4-HMAC-SHA256 Credential=" + accessKey + "/" + scope
                        + ", SignedHeaders=" + signedHeaders
                        + ", Signature=" + signature);
        return headers;
    }

    private static URI buildPresignedUrl(
            int port,
            String method,
            String canonicalUri,
            String accessKey,
            String secretKey,
            String region,
            Instant timestamp,
            long expiresSeconds) throws Exception {
        String amzDate = AMZ_DATE_FMT.format(timestamp);
        String dateStamp = DATE_STAMP_FMT.format(timestamp);
        String scope = dateStamp + "/" + region + "/s3/aws4_request";
        String credential = accessKey + "/" + scope;
        String hostHeader = "localhost:" + port;

        String canonicalQuery = "X-Amz-Algorithm=AWS4-HMAC-SHA256"
                + "&X-Amz-Credential=" + urlEncode(credential)
                + "&X-Amz-Date=" + amzDate
                + "&X-Amz-Expires=" + expiresSeconds
                + "&X-Amz-SignedHeaders=host";

        String canonicalRequest = method + "\n"
                + canonicalUri + "\n"
                + canonicalQuery + "\n"
                + "host:" + hostHeader + "\n\n"
                + "host\n"
                + "UNSIGNED-PAYLOAD";

        String stringToSign = "AWS4-HMAC-SHA256\n"
                + amzDate + "\n"
                + scope + "\n"
                + ChecksumUtil.sha256(canonicalRequest.getBytes(StandardCharsets.UTF_8));

        byte[] signingKey = deriveSigningKey(secretKey, dateStamp, region, "s3");
        String signature = HexFormat.of().formatHex(hmacSha256(signingKey, stringToSign));
        return URI.create("http://localhost:" + port + canonicalUri + "?" + canonicalQuery + "&X-Amz-Signature=" + signature);
    }

    private static byte[] deriveSigningKey(String secretKey, String dateStamp, String region, String service) throws Exception {
        byte[] kSecret = ("AWS4" + secretKey).getBytes(StandardCharsets.UTF_8);
        byte[] kDate = hmacSha256(kSecret, dateStamp);
        byte[] kRegion = hmacSha256(kDate, region);
        byte[] kService = hmacSha256(kRegion, service);
        return hmacSha256(kService, "aws4_request");
    }

    private static byte[] hmacSha256(byte[] key, String data) throws Exception {
        Mac mac = Mac.getInstance("HmacSHA256");
        mac.init(new SecretKeySpec(key, "HmacSHA256"));
        return mac.doFinal(data.getBytes(StandardCharsets.UTF_8));
    }

    private static String urlEncode(String value) {
        return URLEncoder.encode(value, StandardCharsets.UTF_8)
                .replace("+", "%20")
                .replace("*", "%2A")
                .replace("%7E", "~");
    }
}
