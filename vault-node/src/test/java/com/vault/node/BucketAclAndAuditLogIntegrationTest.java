package com.vault.node;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.sun.net.httpserver.HttpServer;
import com.vault.node.election.HeartbeatService;
import com.vault.node.election.NodeState;
import com.vault.node.model.ElectionState;
import com.vault.node.model.Node;
import com.vault.common.model.NodeStatus;
import com.vault.node.repository.ElectionStateRepository;
import com.vault.node.repository.NodeRepository;
import com.vault.node.service.LocalStorageService;
import com.vault.node.service.NodeRegistryService;
import com.vault.node.service.S3CredentialService;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.test.mock.mockito.MockBean;
import org.springframework.boot.test.web.server.LocalServerPort;
import org.springframework.http.MediaType;
import org.springframework.test.context.ContextConfiguration;
import org.springframework.test.context.TestPropertySource;

import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;
import java.net.InetSocketAddress;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.time.Instant;
import java.time.ZoneOffset;
import java.time.format.DateTimeFormatter;
import java.util.HexFormat;
import java.util.List;
import java.util.UUID;

import static org.junit.jupiter.api.Assertions.*;

@SpringBootTest(webEnvironment = SpringBootTest.WebEnvironment.RANDOM_PORT)
@ContextConfiguration(initializers = TestEphemeralCredentials.class)
@TestPropertySource(properties = {
        "spring.datasource.url=jdbc:h2:mem:vault_acl_audit;MODE=PostgreSQL;NON_KEYWORDS=KEY;DATABASE_TO_LOWER=TRUE;DB_CLOSE_DELAY=-1",
        "spring.datasource.driver-class-name=org.h2.Driver",
        "spring.jpa.database-platform=org.hibernate.dialect.H2Dialect",
        "spring.flyway.enabled=false",
        "spring.jpa.hibernate.ddl-auto=create-drop",
        "spring.task.scheduling.enabled=false",
        "vault.node.data-dir=${java.io.tmpdir}/vault-acl-audit-test",
        "vault.durability-tiers.standard.n=1",
        "vault.durability-tiers.standard.w=1",
        "vault.durability-tiers.standard.r=1",
        "vault.s3.region=us-east-1",
        "vault.s3.legacy-api-key-auth=false",
        "vault.security.enforce-bucket-acls=true"
})
class BucketAclAndAuditLogIntegrationTest {

    private static final DateTimeFormatter AMZ_DATE =
            DateTimeFormatter.ofPattern("yyyyMMdd'T'HHmmss'Z'").withZone(ZoneOffset.UTC);
    private static final DateTimeFormatter DATE_STAMP =
            DateTimeFormatter.ofPattern("yyyyMMdd").withZone(ZoneOffset.UTC);

    @LocalServerPort
    private int port;

    @Autowired
    private S3CredentialService s3CredentialService;

    @Autowired
    private NodeRepository nodeRepository;

    @Autowired
    private ElectionStateRepository electionStateRepository;

    @MockBean
    private HeartbeatService heartbeatService;

    @Autowired
    private NodeRegistryService nodeRegistryService;

    @Autowired
    private NodeState nodeState;

    @Autowired
    private LocalStorageService localStorageService;

    private final HttpClient http = HttpClient.newHttpClient();
    private final ObjectMapper mapper = new ObjectMapper();
    private HttpServer peer2;

    @BeforeEach
    void setUpClusterLeader() throws Exception {
        localStorageService.init();
        peer2 = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        java.util.concurrent.ConcurrentHashMap<String, byte[]> peerStore = new java.util.concurrent.ConcurrentHashMap<>();
        peer2.createContext("/internal/", ex -> {
            String path = ex.getRequestURI().getPath();
            String query = ex.getRequestURI().getRawQuery() != null ? ex.getRequestURI().getRawQuery() : "";
            String key = java.util.Arrays.stream(query.split("&"))
                    .filter(p -> p.startsWith("key="))
                    .map(p -> java.net.URLDecoder.decode(p.substring(4), StandardCharsets.UTF_8))
                    .findFirst().orElse("default");
            if (path.endsWith("/verify-digest")) {
                byte[] stored = peerStore.getOrDefault(key, new byte[0]);
                String sha;
                try {
                    sha = sha256Hex(stored);
                } catch (Exception e) {
                    sha = "";
                }
                byte[] json = ("{\"status\":\"VERIFIED\",\"actualChecksum\":\"" + sha
                        + "\",\"actualSizeBytes\":" + stored.length + "}").getBytes(StandardCharsets.UTF_8);
                ex.getResponseHeaders().set("Content-Type", "application/json");
                ex.sendResponseHeaders(200, json.length);
                ex.getResponseBody().write(json);
            } else if ("GET".equalsIgnoreCase(ex.getRequestMethod()) && path.endsWith("/objects")) {
                byte[] stored = peerStore.getOrDefault(key, new byte[0]);
                ex.sendResponseHeaders(200, stored.length);
                ex.getResponseBody().write(stored);
            } else {
                byte[] body = ex.getRequestBody().readAllBytes();
                if ("POST".equalsIgnoreCase(ex.getRequestMethod()) && path.endsWith("/replicate")) {
                    peerStore.put(key, body);
                }
                ex.sendResponseHeaders(200, -1);
            }
            ex.close();
        });
        peer2.start();

        UUID selfId = nodeRegistryService.getSelfNodeId();
        Node self = nodeRepository.findById(selfId).orElseGet(Node::new);
        self.setNodeId(selfId);
        self.setAddress("127.0.0.1:" + port);
        self.setStatus(NodeStatus.UP);
        self.setLastHeartbeat(java.time.OffsetDateTime.now());
        nodeRepository.save(self);

        Node peer = new Node();
        peer.setNodeId(UUID.fromString("22222222-2222-2222-2222-222222222222"));
        peer.setAddress("127.0.0.1:" + peer2.getAddress().getPort());
        peer.setStatus(NodeStatus.UP);
        peer.setLastHeartbeat(java.time.OffsetDateTime.now());
        nodeRepository.save(peer);

        ElectionState es = electionStateRepository.findById(1).orElseGet(ElectionState::new);
        es.setId(1);
        es.setLeaderId(selfId);
        es.setCurrentTerm(10L);
        es.setLeaseExpires(java.time.OffsetDateTime.now().plusMinutes(5));
        electionStateRepository.save(es);
        nodeRegistryService.refreshRing();
        nodeState.setLeaderId(selfId, 10L);
    }

    @AfterEach
    void tearDownPeer() {
        if (peer2 != null) {
            peer2.stop(0);
        }
    }

    @Test
    void bucketOwnershipAclsIsolateTenantsAndAuditEventsCaptureActions() throws Exception {
        var credA = s3CredentialService.createCredential("tenant-a", List.of("read", "write"));
        var credB = s3CredentialService.createCredential("tenant-b", List.of("read", "write"));
        var credAdmin = s3CredentialService.createCredential("tenant-admin", List.of("admin"));

        String bucket = "acl-tenant-a-" + UUID.randomUUID().toString().substring(0, 6);

        // Tenant A creates bucket & puts object
        HttpResponse<String> createResp = signedSend(
                "PUT", "/s3/" + bucket, "", credA.accessKeyId(), credA.secretAccessKey());
        assertEquals(200, createResp.statusCode(), createResp.body());

        HttpResponse<String> putResp = signedSend(
                "PUT", "/s3/" + bucket + "/secret.txt", "classified", credA.accessKeyId(), credA.secretAccessKey());
        assertEquals(200, putResp.statusCode(), putResp.body());

        // Tenant A can list and read its own bucket
        assertTrue(signedSend("GET", "/s3/", "", credA.accessKeyId(), credA.secretAccessKey()).body().contains(bucket));
        assertEquals(200, signedSend("GET", "/s3/" + bucket + "/secret.txt", "", credA.accessKeyId(), credA.secretAccessKey()).statusCode());

        // Tenant B cannot see bucket in ListBuckets, cannot HEAD/GET/PUT/DELETE/ListObjectsV2/CreateBucket
        String bBuckets = signedSend("GET", "/s3/", "", credB.accessKeyId(), credB.secretAccessKey()).body();
        assertFalse(bBuckets.contains(bucket), "Tenant B must not see Tenant A's bucket in ListBuckets");
        assertEquals(403, signedSend("HEAD", "/s3/" + bucket, "", credB.accessKeyId(), credB.secretAccessKey()).statusCode());
        assertEquals(403, signedSend("GET", "/s3/" + bucket, "", credB.accessKeyId(), credB.secretAccessKey()).statusCode());
        assertEquals(403, signedSend("PUT", "/s3/" + bucket, "", credB.accessKeyId(), credB.secretAccessKey()).statusCode());
        assertEquals(403, signedSend("GET", "/s3/" + bucket + "/secret.txt", "", credB.accessKeyId(), credB.secretAccessKey()).statusCode());
        assertEquals(403, signedSend("HEAD", "/s3/" + bucket + "/secret.txt", "", credB.accessKeyId(), credB.secretAccessKey()).statusCode());
        assertEquals(403, signedSend("PUT", "/s3/" + bucket + "/evil.txt", "nope", credB.accessKeyId(), credB.secretAccessKey()).statusCode());
        assertEquals(403, signedSend("DELETE", "/s3/" + bucket + "/secret.txt", "", credB.accessKeyId(), credB.secretAccessKey()).statusCode());

        // Admin credential can read & list Tenant A's bucket
        assertTrue(signedSend("GET", "/s3/", "", credAdmin.accessKeyId(), credAdmin.secretAccessKey()).body().contains(bucket));
        assertEquals(200, signedSend("GET", "/s3/" + bucket + "/secret.txt", "", credAdmin.accessKeyId(), credAdmin.secretAccessKey()).statusCode());

        // Delete object and bucket as Tenant A
        assertEquals(204, signedSend("DELETE", "/s3/" + bucket + "/secret.txt", "", credA.accessKeyId(), credA.secretAccessKey()).statusCode());
        assertEquals(204, signedSend("DELETE", "/s3/" + bucket, "", credA.accessKeyId(), credA.secretAccessKey()).statusCode());

        // Non-admin API key cannot access /api/v1/admin/audit-events
        HttpRequest createReadKey = HttpRequest.newBuilder()
                .uri(URI.create("http://127.0.0.1:" + port + "/api/v1/admin/keys"))
                .header("X-API-Key", TestEphemeralCredentials.clientKey())
                .header("Content-Type", MediaType.APPLICATION_JSON_VALUE)
                .POST(HttpRequest.BodyPublishers.ofString("{\"name\":\"reader\",\"scopes\":[\"read\"]}"))
                .build();
        HttpResponse<String> keyResp = http.send(createReadKey, HttpResponse.BodyHandlers.ofString());
        assertEquals(201, keyResp.statusCode());
        String readerKey = mapper.readTree(keyResp.body()).get("key").asText();

        HttpRequest deniedAuditReq = HttpRequest.newBuilder()
                .uri(URI.create("http://127.0.0.1:" + port + "/api/v1/admin/audit-events"))
                .header("X-API-Key", readerKey)
                .GET()
                .build();
        assertEquals(403, http.send(deniedAuditReq, HttpResponse.BodyHandlers.ofString()).statusCode());

        // Admin can query audit events and see API_KEY_CREATE, BUCKET_CREATE, BUCKET_ACCESS_DENIED, OBJECT_DELETE, BUCKET_DELETE
        HttpRequest auditReq = HttpRequest.newBuilder()
                .uri(URI.create("http://127.0.0.1:" + port + "/api/v1/admin/audit-events?limit=50"))
                .header("X-API-Key", TestEphemeralCredentials.clientKey())
                .GET()
                .build();
        HttpResponse<String> auditResp = http.send(auditReq, HttpResponse.BodyHandlers.ofString());
        assertEquals(200, auditResp.statusCode());
        assertFalse(auditResp.body().contains(readerKey), "Audit log must never expose plaintext API keys");

        JsonNode root = mapper.readTree(auditResp.body());
        String actionsJson = root.get("events").toString();
        assertTrue(actionsJson.contains("API_KEY_CREATE"));
        assertTrue(actionsJson.contains("BUCKET_CREATE"));
        assertTrue(actionsJson.contains("BUCKET_ACCESS_DENIED"));
        assertTrue(actionsJson.contains("OBJECT_DELETE"));
        assertTrue(actionsJson.contains("BUCKET_DELETE"));

        // Append-only: POST/DELETE on /api/v1/admin/audit-events must not succeed
        HttpRequest deleteAudit = HttpRequest.newBuilder()
                .uri(URI.create("http://127.0.0.1:" + port + "/api/v1/admin/audit-events"))
                .header("X-API-Key", TestEphemeralCredentials.clientKey())
                .DELETE()
                .build();
        assertEquals(405, http.send(deleteAudit, HttpResponse.BodyHandlers.ofString()).statusCode());
    }

    private HttpResponse<String> signedSend(
            String method, String path, String body, String accessKey, String secretKey) throws Exception {
        byte[] payload = body.getBytes(StandardCharsets.UTF_8);
        String payloadHash = sha256Hex(payload);
        Instant now = Instant.now();
        String amzDate = AMZ_DATE.format(now);
        String dateStamp = DATE_STAMP.format(now);
        String host = "127.0.0.1:" + port;

        String canonicalHeaders = "host:" + host + "\n"
                + "x-amz-content-sha256:" + payloadHash + "\n"
                + "x-amz-date:" + amzDate + "\n";
        String signedHeaders = "host;x-amz-content-sha256;x-amz-date";
        String canonicalRequest = method + "\n" + path + "\n\n" + canonicalHeaders + "\n" + signedHeaders + "\n" + payloadHash;
        String scope = dateStamp + "/us-east-1/s3/aws4_request";
        String stringToSign = "AWS4-HMAC-SHA256\n" + amzDate + "\n" + scope + "\n" + sha256Hex(canonicalRequest.getBytes(StandardCharsets.UTF_8));
        byte[] kDate = hmac("AWS4" + secretKey, dateStamp);
        byte[] kRegion = hmac(kDate, "us-east-1");
        byte[] kService = hmac(kRegion, "s3");
        byte[] kSigning = hmac(kService, "aws4_request");
        String signature = HexFormat.of().formatHex(hmac(kSigning, stringToSign));
        String auth = "AWS4-HMAC-SHA256 Credential=" + accessKey + "/" + scope
                + ", SignedHeaders=" + signedHeaders + ", Signature=" + signature;

        HttpRequest.BodyPublisher publisher = ("GET".equals(method) || "HEAD".equals(method) || "DELETE".equals(method))
                ? HttpRequest.BodyPublishers.noBody()
                : HttpRequest.BodyPublishers.ofByteArray(payload);
        HttpRequest req = HttpRequest.newBuilder()
                .uri(URI.create("http://" + host + path))
                .header("x-amz-date", amzDate)
                .header("x-amz-content-sha256", payloadHash)
                .header("Authorization", auth)
                .method(method, publisher)
                .build();
        return http.send(req, HttpResponse.BodyHandlers.ofString());
    }

    private static String sha256Hex(byte[] bytes) throws Exception {
        return HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(bytes));
    }

    private static byte[] hmac(String key, String data) throws Exception {
        return hmac(key.getBytes(StandardCharsets.UTF_8), data);
    }

    private static byte[] hmac(byte[] key, String data) throws Exception {
        Mac mac = Mac.getInstance("HmacSHA256");
        mac.init(new SecretKeySpec(key, "HmacSHA256"));
        return mac.doFinal(data.getBytes(StandardCharsets.UTF_8));
    }
}
