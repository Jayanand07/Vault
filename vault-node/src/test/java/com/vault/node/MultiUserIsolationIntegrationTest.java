package com.vault.node;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.sun.net.httpserver.HttpServer;
import com.vault.common.model.NodeStatus;
import com.vault.common.util.ChecksumUtil;
import com.vault.node.election.HeartbeatService;
import com.vault.node.election.NodeState;
import com.vault.node.model.ElectionState;
import com.vault.node.model.Node;
import com.vault.node.repository.ElectionStateRepository;
import com.vault.node.repository.NodeRepository;
import com.vault.node.security.JwksJwtVerifier;
import com.vault.node.service.LocalStorageService;
import com.vault.node.service.NodeRegistryService;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.test.mock.mockito.MockBean;
import org.springframework.boot.test.web.server.LocalServerPort;
import org.springframework.http.MediaType;
import org.springframework.test.context.ContextConfiguration;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;
import org.springframework.test.context.TestPropertySource;

import java.math.BigInteger;
import java.net.InetSocketAddress;
import java.net.URI;
import java.net.URLDecoder;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.Signature;
import java.security.interfaces.RSAPublicKey;
import java.time.Instant;
import java.time.OffsetDateTime;
import java.util.Arrays;
import java.util.Base64;
import java.util.UUID;
import java.util.concurrent.ConcurrentHashMap;

import static org.junit.jupiter.api.Assertions.*;

@SpringBootTest(webEnvironment = SpringBootTest.WebEnvironment.RANDOM_PORT)
@ContextConfiguration(initializers = TestEphemeralCredentials.class)
@TestPropertySource(properties = {
        "spring.datasource.url=jdbc:h2:mem:vault_pr31_multi_user;MODE=PostgreSQL;NON_KEYWORDS=KEY;DATABASE_TO_LOWER=TRUE;DB_CLOSE_DELAY=-1",
        "spring.datasource.driver-class-name=org.h2.Driver",
        "spring.jpa.database-platform=org.hibernate.dialect.H2Dialect",
        "spring.flyway.enabled=false",
        "spring.jpa.hibernate.ddl-auto=create-drop",
        "spring.task.scheduling.enabled=false",
        "vault.security.jwt.enabled=true",
        "vault.security.jwt.issuer=https://auth.vault.local",
        "vault.security.jwt.allow-insecure-http=true",
        "vault.node.data-dir=${java.io.tmpdir}/vault-pr31-multi-user-test"
})
class MultiUserIsolationIntegrationTest {

    private static final Base64.Encoder B64_URL = Base64.getUrlEncoder().withoutPadding();
    private static final KeyPair RSA_PAIR;
    private static final HttpServer JWKS_SERVER;

    static {
        try {
            KeyPairGenerator gen = KeyPairGenerator.getInstance("RSA");
            gen.initialize(2048);
            RSA_PAIR = gen.generateKeyPair();
            RSAPublicKey pub = (RSAPublicKey) RSA_PAIR.getPublic();
            String jwks = "{\"keys\":[{\"kty\":\"RSA\",\"use\":\"sig\",\"kid\":\"t1\",\"alg\":\"RS256\","
                    + "\"n\":\"" + unsignedB64(pub.getModulus()) + "\","
                    + "\"e\":\"" + unsignedB64(pub.getPublicExponent()) + "\"}]}";
            JWKS_SERVER = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
            JWKS_SERVER.createContext("/jwks.json", ex -> {
                byte[] b = jwks.getBytes(StandardCharsets.UTF_8);
                ex.getResponseHeaders().set("Content-Type", "application/json");
                ex.sendResponseHeaders(200, b.length);
                ex.getResponseBody().write(b);
                ex.close();
            });
            JWKS_SERVER.start();
        } catch (Exception e) {
            throw new IllegalStateException(e);
        }
    }

    @DynamicPropertySource
    static void registerJwks(DynamicPropertyRegistry registry) {
        registry.add("vault.security.jwt.jwks-uri",
                () -> "http://127.0.0.1:" + JWKS_SERVER.getAddress().getPort() + "/jwks.json");
    }

    @LocalServerPort
    private int port;

    @Autowired private NodeRepository nodeRepository;
    @Autowired private ElectionStateRepository electionStateRepository;
    @Autowired private NodeRegistryService nodeRegistryService;
    @Autowired private NodeState nodeState;
    @Autowired private LocalStorageService localStorageService;
    @Autowired private JwksJwtVerifier jwksJwtVerifier;
    @MockBean private HeartbeatService heartbeatService;

    private final HttpClient http = HttpClient.newHttpClient();
    private final ObjectMapper mapper = new ObjectMapper();
    private HttpServer peer2;

    @BeforeEach
    void setUp() throws Exception {
        localStorageService.init();
        peer2 = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        ConcurrentHashMap<String, byte[]> store = new ConcurrentHashMap<>();
        peer2.createContext("/internal/", ex -> {
            String path = ex.getRequestURI().getPath();
            String query = ex.getRequestURI().getRawQuery() != null ? ex.getRequestURI().getRawQuery() : "";
            String key = Arrays.stream(query.split("&"))
                    .filter(p -> p.startsWith("key="))
                    .map(p -> URLDecoder.decode(p.substring(4), StandardCharsets.UTF_8))
                    .findFirst().orElse("default");
            String ver = Arrays.stream(query.split("&"))
                    .filter(p -> p.startsWith("version="))
                    .map(p -> p.substring(8))
                    .findFirst().orElse("1");
            String slot = key + "@" + ver;
            if (path.endsWith("/verify-digest")) {
                byte[] stored = store.getOrDefault(slot, new byte[0]);
                byte[] json = ("{\"status\":\"VERIFIED\",\"actualChecksum\":\"" + ChecksumUtil.sha256(stored)
                        + "\",\"actualSizeBytes\":" + stored.length + "}").getBytes(StandardCharsets.UTF_8);
                ex.getResponseHeaders().set("Content-Type", "application/json");
                ex.sendResponseHeaders(200, json.length);
                ex.getResponseBody().write(json);
            } else {
                byte[] body = ex.getRequestBody().readAllBytes();
                if ("POST".equalsIgnoreCase(ex.getRequestMethod()) && path.endsWith("/replicate")) {
                    store.put(slot, body);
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
        self.setLastHeartbeat(OffsetDateTime.now());
        nodeRepository.save(self);

        Node peer = new Node();
        peer.setNodeId(UUID.fromString("22222222-2222-2222-2222-222222222222"));
        peer.setAddress("127.0.0.1:" + peer2.getAddress().getPort());
        peer.setStatus(NodeStatus.UP);
        peer.setLastHeartbeat(OffsetDateTime.now());
        nodeRepository.save(peer);

        ElectionState es = electionStateRepository.findById(1).orElseGet(ElectionState::new);
        es.setId(1);
        es.setLeaderId(selfId);
        es.setCurrentTerm(12L);
        es.setLeaseExpires(OffsetDateTime.now().plusMinutes(5));
        electionStateRepository.save(es);
        nodeRegistryService.refreshRing();
        nodeState.setLeaderId(selfId, 12L);
    }

    @AfterEach
    void tearDown() {
        if (peer2 != null) peer2.stop(0);
    }

    @Test
    void twoTenantUsersAreFullyIsolatedAcrossBucketsSearchSyncAndShareLinks() throws Exception {
        assertTrue(jwksJwtVerifier.isEnabled());
        String tokenA = signJwt("alice", "tenant-a");
        String tokenB = signJwt("bob", "tenant-b");
        String adminKey = TestEphemeralCredentials.clientKey();

        // Each user creates their own bucket
        assertEquals(201, sendBearer("PUT", "/api/v1/buckets/team-a", tokenA, null, null).statusCode());
        assertEquals(201, sendBearer("PUT", "/api/v1/buckets/team-b", tokenB, null, null).statusCode());

        // Bucket listing returns only caller's own buckets (both for admin)
        String listA = sendBearer("GET", "/api/v1/buckets", tokenA, null, null).body();
        String listB = sendBearer("GET", "/api/v1/buckets", tokenB, null, null).body();
        assertTrue(listA.contains("team-a") && !listA.contains("team-b"));
        assertTrue(listB.contains("team-b") && !listB.contains("team-a"));

        HttpResponse<String> adminBuckets = http.send(HttpRequest.newBuilder()
                .uri(URI.create("http://127.0.0.1:" + port + "/api/v1/buckets"))
                .header("X-API-Key", adminKey).GET().build(), HttpResponse.BodyHandlers.ofString());
        assertTrue(adminBuckets.body().contains("team-a") && adminBuckets.body().contains("team-b"));

        // Uploads & cross-tenant rejection
        assertEquals(201, sendBearer("PUT", "/api/v1/objects?key=team-a/secret.txt", tokenA, "alice-data", "text/plain").statusCode());
        assertEquals(201, sendBearer("PUT", "/api/v1/objects?key=team-b/plan.txt", tokenB, "bob-data", "text/plain").statusCode());
        assertEquals(403, sendBearer("GET", "/api/v1/objects?key=team-b/plan.txt", tokenA, null, null).statusCode());
        assertEquals(403, sendBearer("DELETE", "/api/v1/objects?key=team-b/plan.txt", tokenA, null, null).statusCode());

        // Un-prefixed search refused; bucket-prefixed search returns own file only
        assertEquals(403, sendBearer("GET", "/api/v1/platform/search?q=secret", tokenA, null, null).statusCode());
        assertTrue(sendBearer("GET", "/api/v1/platform/search?q=secret&prefix=team-a/", tokenA, null, null).body().contains("team-a/secret.txt"));
        assertEquals(403, sendBearer("GET", "/api/v1/platform/search?q=plan&prefix=team-b/", tokenA, null, null).statusCode());

        // Sync feed is filtered strictly by tenant ownership
        JsonNode syncA = mapper.readTree(sendBearer("GET", "/api/v1/sync/changes?cursor=0&limit=50", tokenA, null, null).body());
        assertTrue(syncA.get("changes").toString().contains("team-a/secret.txt"));
        assertFalse(syncA.get("changes").toString().contains("team-b/plan.txt"));

        // Share link creation/listing/revocation isolated by owner
        HttpResponse<String> shareB = sendBearer("POST", "/api/v1/shares", tokenB,
                "{\"objectId\":\"team-b/plan.txt\",\"ttlSeconds\":300}", MediaType.APPLICATION_JSON_VALUE);
        assertEquals(201, shareB.statusCode(), shareB.body());
        String shareBId = mapper.readTree(shareB.body()).get("id").asText();
        assertEquals(403, sendBearer("GET", "/api/v1/shares?key=team-b/plan.txt", tokenA, null, null).statusCode());
        assertEquals(403, sendBearer("DELETE", "/api/v1/shares/" + shareBId, tokenA, null, null).statusCode());
        assertEquals(204, sendBearer("DELETE", "/api/v1/shares/" + shareBId, tokenB, null, null).statusCode());

        // /app redirects to /app/index.html with strict default CSP
        HttpResponse<String> appRedirect = http.send(HttpRequest.newBuilder()
                .uri(URI.create("http://127.0.0.1:" + port + "/app"))
                .GET().build(), HttpResponse.BodyHandlers.ofString());
        assertEquals(302, appRedirect.statusCode());
        assertTrue(appRedirect.headers().firstValue("Location").orElse("").endsWith("/app/index.html"));
        assertTrue(appRedirect.headers().firstValue("Content-Security-Policy").orElse("").contains("connect-src 'self';"));
    }

    private HttpResponse<String> sendBearer(String method, String path, String token, String body, String ct) throws Exception {
        HttpRequest.Builder b = HttpRequest.newBuilder()
                .uri(URI.create("http://127.0.0.1:" + port + path))
                .header("Authorization", "Bearer " + token);
        if (ct != null) b.header("Content-Type", ct);
        b.method(method, body == null ? HttpRequest.BodyPublishers.noBody() : HttpRequest.BodyPublishers.ofString(body));
        return http.send(b.build(), HttpResponse.BodyHandlers.ofString());
    }

    private static String signJwt(String sub, String tenantId) throws Exception {
        long exp = Instant.now().plusSeconds(600).getEpochSecond();
        String hdr = B64_URL.encodeToString("{\"alg\":\"RS256\",\"typ\":\"JWT\",\"kid\":\"t1\"}".getBytes(StandardCharsets.UTF_8));
        String claims = "{\"iss\":\"https://auth.vault.local\",\"sub\":\"" + sub + "\",\"exp\":" + exp
                + ",\"role\":\"authenticated\",\"app_metadata\":{\"tenant_id\":\"" + tenantId + "\"}}";
        String body = B64_URL.encodeToString(claims.getBytes(StandardCharsets.UTF_8));
        Signature sig = Signature.getInstance("SHA256withRSA");
        sig.initSign(RSA_PAIR.getPrivate());
        sig.update((hdr + "." + body).getBytes(StandardCharsets.US_ASCII));
        return hdr + "." + body + "." + B64_URL.encodeToString(sig.sign());
    }

    private static String unsignedB64(BigInteger val) {
        byte[] raw = val.toByteArray();
        if (raw.length > 1 && raw[0] == 0) {
            byte[] trimmed = new byte[raw.length - 1];
            System.arraycopy(raw, 1, trimmed, 0, trimmed.length);
            raw = trimmed;
        }
        return B64_URL.encodeToString(raw);
    }
}
