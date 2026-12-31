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
import org.springframework.test.context.TestPropertySource;

import java.net.InetSocketAddress;
import java.net.URI;
import java.net.URLDecoder;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.time.OffsetDateTime;
import java.util.Arrays;
import java.util.UUID;
import java.util.concurrent.ConcurrentHashMap;

import static org.junit.jupiter.api.Assertions.*;

@SpringBootTest(webEnvironment = SpringBootTest.WebEnvironment.RANDOM_PORT)
@ContextConfiguration(initializers = TestEphemeralCredentials.class)
@TestPropertySource(properties = {
        "spring.datasource.url=jdbc:h2:mem:vault_v18_platform;MODE=PostgreSQL;NON_KEYWORDS=KEY;DATABASE_TO_LOWER=TRUE;DB_CLOSE_DELAY=-1",
        "spring.datasource.driver-class-name=org.h2.Driver",
        "spring.jpa.database-platform=org.hibernate.dialect.H2Dialect",
        "spring.flyway.enabled=false",
        "spring.jpa.hibernate.ddl-auto=create-drop",
        "spring.task.scheduling.enabled=false",
        "vault.node.data-dir=${java.io.tmpdir}/vault-v18-platform-test"
})
class V18PlatformFoundationIntegrationTest {

    @LocalServerPort
    private int port;

    @Autowired
    private NodeRepository nodeRepository;

    @Autowired
    private ElectionStateRepository electionStateRepository;

    @Autowired
    private NodeRegistryService nodeRegistryService;

    @Autowired
    private NodeState nodeState;

    @Autowired
    private LocalStorageService localStorageService;

    @MockBean
    private HeartbeatService heartbeatService;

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
                String sha = ChecksumUtil.sha256(stored);
                byte[] json = ("{\"status\":\"VERIFIED\",\"actualChecksum\":\"" + sha
                        + "\",\"actualSizeBytes\":" + stored.length + "}").getBytes(StandardCharsets.UTF_8);
                ex.getResponseHeaders().set("Content-Type", "application/json");
                ex.sendResponseHeaders(200, json.length);
                ex.getResponseBody().write(json);
            } else if ("GET".equalsIgnoreCase(ex.getRequestMethod()) && path.endsWith("/objects")) {
                byte[] stored = store.getOrDefault(slot, new byte[0]);
                ex.sendResponseHeaders(200, stored.length);
                ex.getResponseBody().write(stored);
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
        es.setCurrentTerm(10L);
        es.setLeaseExpires(OffsetDateTime.now().plusMinutes(5));
        electionStateRepository.save(es);
        nodeRegistryService.refreshRing();
        nodeState.setLeaderId(selfId, 10L);
    }

    @AfterEach
    void tearDown() {
        if (peer2 != null) {
            peer2.stop(0);
        }
    }

    @Test
    void versionsMetadataSearchWormRetentionTrashRestoreSyncSharesTenantsAndLifecycleWorkEndToEnd() throws Exception {
        String adminKey = TestEphemeralCredentials.clientKey();
        String key = "finance/q4-report.txt";

        // Issue a write-scoped (non-admin) API key to verify WORM downgrade protection & admin tenant guard
        HttpResponse<String> rwResp = send("POST", "/api/v1/admin/keys", adminKey,
                "{\"name\":\"writer\",\"scopes\":[\"read\",\"write\"]}", MediaType.APPLICATION_JSON_VALUE);
        assertEquals(201, rwResp.statusCode(), rwResp.body());
        String rwKey = mapper.readTree(rwResp.body()).get("key").asText();

        // 1. Upload v1 and overwrite v2
        assertEquals(201, send("PUT", "/api/v1/objects?key=" + key, adminKey, "report-v1", "text/plain").statusCode());
        assertEquals(201, send("PUT", "/api/v1/objects?key=" + key, adminKey, "report-v2", "text/plain").statusCode());

        JsonNode versions = mapper.readTree(send("GET", "/api/v1/platform/versions?key=" + key, adminKey, null, null).body());
        assertEquals(2, versions.get("versions").size());

        // 2. Custom metadata + search
        HttpResponse<String> metaResp = send("PUT", "/api/v1/platform/metadata?key=" + key, adminKey,
                "{\"category\":\"invoice\",\"owner\":\"acme\"}", MediaType.APPLICATION_JSON_VALUE);
        assertEquals(200, metaResp.statusCode(), metaResp.body());
        JsonNode searchHit = mapper.readTree(
                send("GET", "/api/v1/platform/search?q=invoice&prefix=finance/", adminKey, null, null).body());
        assertEquals(1, searchHit.get("count").asInt());
        assertEquals(key, searchHit.get("results").get(0).get("objectId").asText());

        // Escaped wildcard does not match unrelated keys
        JsonNode wildcardSearch = mapper.readTree(
                send("GET", "/api/v1/platform/search?q=%25&prefix=finance/", adminKey, null, null).body());
        assertEquals(0, wildcardSearch.get("count").asInt());

        // 3. WORM retention + legal hold block DELETE and overwrite; non-admin cannot shorten lock
        String futureIso = OffsetDateTime.now().plusDays(30).toString();
        String shorterIso = OffsetDateTime.now().plusDays(1).toString();
        String pastIso = OffsetDateTime.now().minusMinutes(5).toString();
        assertEquals(200, send("PUT", "/api/v1/platform/retention?key=" + key, adminKey,
                "{\"retentionUntil\":\"" + futureIso + "\",\"legalHold\":true}", MediaType.APPLICATION_JSON_VALUE).statusCode());

        assertEquals(403, send("DELETE", "/api/v1/objects?key=" + key, adminKey, null, null).statusCode());
        assertEquals(403, send("PUT", "/api/v1/objects?key=" + key, adminKey, "tampered", "text/plain").statusCode());
        assertEquals(403, send("PUT", "/api/v1/platform/retention?key=" + key, rwKey,
                "{\"retentionUntil\":\"" + shorterIso + "\"}", MediaType.APPLICATION_JSON_VALUE).statusCode());

        // Enable soft-delete Trash retention on 'finance' bucket so prior versions survive delete
        assertEquals(200, send("PUT", "/api/v1/buckets/finance/soft-delete", adminKey,
                "{\"retentionDays\":30}", MediaType.APPLICATION_JSON_VALUE).statusCode());

        // Admin releases lock and deletes (soft-delete tombstone)
        assertEquals(200, send("PUT", "/api/v1/platform/retention?key=" + key, adminKey,
                "{\"retentionUntil\":\"" + pastIso + "\",\"legalHold\":false}", MediaType.APPLICATION_JSON_VALUE).statusCode());
        assertEquals(204, send("DELETE", "/api/v1/objects?key=" + key, adminKey, null, null).statusCode());
        assertEquals(404, send("GET", "/api/v1/objects?key=" + key, adminKey, null, null).statusCode());

        // 4. Trash restore v1 -> live again with exact v1 bytes
        HttpResponse<String> restoreResp = send("POST", "/api/v1/platform/restore?key=" + key + "&version=1", adminKey, "", null);
        assertEquals(201, restoreResp.statusCode(), restoreResp.body());
        HttpResponse<String> getRestored = send("GET", "/api/v1/objects?key=" + key, adminKey, null, null);
        assertEquals(200, getRestored.statusCode());
        assertEquals("report-v1", getRestored.body());

        // 5. Offline-sync delta feed (monotonic cursor)
        JsonNode feed1 = mapper.readTree(send("GET", "/api/v1/sync/changes?cursor=0&limit=50", adminKey, null, null).body());
        assertTrue(feed1.get("changes").size() >= 3);
        long nextCursor = feed1.get("nextCursor").asLong();
        assertTrue(nextCursor > 0);
        JsonNode feed2 = mapper.readTree(
                send("GET", "/api/v1/sync/changes?cursor=" + nextCursor + "&limit=50", adminKey, null, null).body());
        assertEquals(0, feed2.get("changes").size());

        // 6. Expiring, password-protected, single-use share link
        String sharePass = TestEphemeralCredentials.freshHex32();
        HttpResponse<String> shareCreate = send("POST", "/api/v1/shares", adminKey,
                "{\"objectId\":\"" + key + "\",\"ttlSeconds\":300,\"maxDownloads\":1,\"password\":\"" + sharePass + "\"}",
                MediaType.APPLICATION_JSON_VALUE);
        assertEquals(201, shareCreate.statusCode(), shareCreate.body());
        JsonNode shareJson = mapper.readTree(shareCreate.body());
        String shareId = shareJson.get("id").asText();
        String sharePath = shareJson.get("sharePath").asText();
        String rawToken = shareJson.get("token").asText();

        String shareListBody = send("GET", "/api/v1/shares?key=" + key, adminKey, null, null).body();
        assertFalse(shareListBody.contains(rawToken), "Listing share links must never expose plaintext tokens");
        assertFalse(shareListBody.contains(sharePass), "Listing share links must never expose passwords");

        assertEquals(404, sendPublicGet("/s/nonexistent-token-value", null).statusCode());
        assertEquals(403, sendPublicGet(sharePath, "wrong-password").statusCode());
        HttpResponse<String> sharedOk = sendPublicGet(sharePath + "?download=true", sharePass);
        assertEquals(200, sharedOk.statusCode(), sharedOk.body());
        assertEquals("report-v1", sharedOk.body());
        assertTrue(sharedOk.headers().firstValue("Content-Disposition").orElse("").contains("attachment"));
        assertEquals(429, sendPublicGet(sharePath, sharePass).statusCode());
        assertEquals(204, send("DELETE", "/api/v1/shares/" + shareId, adminKey, null, null).statusCode());
        assertEquals(410, sendPublicGet(sharePath, sharePass).statusCode());

        // 7. Tenant registry (admin-only) & bucket lifecycle rules
        assertEquals(403, send("POST", "/api/v1/admin/tenants", rwKey,
                "{\"slug\":\"acme-corp\",\"name\":\"Acme Corp\"}", MediaType.APPLICATION_JSON_VALUE).statusCode());
        HttpResponse<String> tenantResp = send("POST", "/api/v1/admin/tenants", adminKey,
                "{\"slug\":\"acme-corp\",\"name\":\"Acme Corp\",\"planTier\":\"pro\",\"quotaBytes\":10737418240}",
                MediaType.APPLICATION_JSON_VALUE);
        assertEquals(201, tenantResp.statusCode(), tenantResp.body());
        assertTrue(send("GET", "/api/v1/admin/tenants", adminKey, null, null).body().contains("acme-corp"));

        HttpResponse<String> lcResp = send("POST", "/api/v1/buckets/finance/lifecycle", adminKey,
                "{\"prefix\":\"logs/\",\"expireAfterDays\":30,\"keepLastVersions\":3}", MediaType.APPLICATION_JSON_VALUE);
        assertEquals(201, lcResp.statusCode(), lcResp.body());
        String ruleId = mapper.readTree(lcResp.body()).get("id").asText();
        assertTrue(send("GET", "/api/v1/buckets/finance/lifecycle", adminKey, null, null).body().contains(ruleId));
        assertEquals(204, send("DELETE", "/api/v1/buckets/finance/lifecycle/" + ruleId, adminKey, null, null).statusCode());

        // 8. Audit trail recorded everything without leaking secrets
        String auditBody = send("GET", "/api/v1/admin/audit-events?limit=100", adminKey, null, null).body();
        assertTrue(auditBody.contains("OBJECT_RETENTION_UPDATE"));
        assertTrue(auditBody.contains("OBJECT_RESTORE"));
        assertTrue(auditBody.contains("SHARE_LINK_CREATE"));
        assertTrue(auditBody.contains("SHARE_LINK_REVOKE"));
        assertTrue(auditBody.contains("TENANT_CREATE"));
        assertTrue(auditBody.contains("LIFECYCLE_RULE_CREATE"));
        assertTrue(auditBody.contains("LIFECYCLE_RULE_DELETE"));
        assertFalse(auditBody.contains(rawToken));
        assertFalse(auditBody.contains(sharePass));
    }

    private HttpResponse<String> send(
            String method, String path, String apiKey, String body, String contentType) throws Exception {
        HttpRequest.Builder builder = HttpRequest.newBuilder()
                .uri(URI.create("http://127.0.0.1:" + port + path))
                .header("X-API-Key", apiKey);
        if (contentType != null) {
            builder.header("Content-Type", contentType);
        }
        HttpRequest.BodyPublisher pub = body == null
                ? HttpRequest.BodyPublishers.noBody()
                : HttpRequest.BodyPublishers.ofString(body);
        builder.method(method, pub);
        return http.send(builder.build(), HttpResponse.BodyHandlers.ofString());
    }

    private HttpResponse<String> sendPublicGet(String path, String password) throws Exception {
        HttpRequest.Builder builder = HttpRequest.newBuilder()
                .uri(URI.create("http://127.0.0.1:" + port + path))
                .GET();
        if (password != null) {
            builder.header("X-Share-Password", password);
        }
        return http.send(builder.build(), HttpResponse.BodyHandlers.ofString());
    }
}
