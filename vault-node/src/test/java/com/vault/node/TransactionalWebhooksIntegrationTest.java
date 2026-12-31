package com.vault.node;

import com.sun.net.httpserver.HttpServer;
import com.vault.common.model.NodeStatus;
import com.vault.common.util.ChecksumUtil;
import com.vault.node.election.HeartbeatService;
import com.vault.node.election.NodeState;
import com.vault.node.model.ElectionState;
import com.vault.node.model.Node;
import com.vault.node.model.S3Bucket;
import com.vault.node.model.Tenant;
import com.vault.node.model.WebhookDelivery;
import com.vault.node.repository.ElectionStateRepository;
import com.vault.node.repository.NodeRepository;
import com.vault.node.repository.S3BucketRepository;
import com.vault.node.repository.WebhookDeliveryRepository;
import com.vault.node.service.LocalStorageService;
import com.vault.node.service.NodeRegistryService;
import com.vault.node.service.PlatformService;
import com.vault.node.service.WebhookService;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.test.mock.mockito.MockBean;
import org.springframework.boot.test.web.server.LocalServerPort;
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
import java.util.List;
import java.util.UUID;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.CopyOnWriteArrayList;

import static org.junit.jupiter.api.Assertions.*;

@SpringBootTest(webEnvironment = SpringBootTest.WebEnvironment.RANDOM_PORT)
@ContextConfiguration(initializers = TestEphemeralCredentials.class)
@TestPropertySource(properties = {
        "spring.datasource.url=jdbc:h2:mem:vault_pr33_webhooks;MODE=PostgreSQL;NON_KEYWORDS=KEY;DATABASE_TO_LOWER=TRUE;DB_CLOSE_DELAY=-1",
        "spring.datasource.driver-class-name=org.h2.Driver",
        "spring.jpa.database-platform=org.hibernate.dialect.H2Dialect",
        "spring.flyway.enabled=false",
        "spring.jpa.hibernate.ddl-auto=create-drop",
        "spring.task.scheduling.enabled=false",
        "vault.webhooks.allow-private-targets=true",
        "vault.node.data-dir=${java.io.tmpdir}/vault-pr33-webhooks-test"
})
class TransactionalWebhooksIntegrationTest {

    record Received(String hookName, String event, String signature, String body) {}

    @LocalServerPort private int port;

    @Autowired private NodeRepository nodeRepository;
    @Autowired private ElectionStateRepository electionStateRepository;
    @Autowired private NodeRegistryService nodeRegistryService;
    @Autowired private NodeState nodeState;
    @Autowired private LocalStorageService localStorageService;
    @Autowired private PlatformService platformService;
    @Autowired private S3BucketRepository s3BucketRepository;
    @Autowired private WebhookService webhookService;
    @Autowired private WebhookDeliveryRepository deliveryRepository;
    @MockBean private HeartbeatService heartbeatService;

    private final HttpClient http = HttpClient.newHttpClient();
    private final List<Received> received = new CopyOnWriteArrayList<>();
    private HttpServer peer2;
    private HttpServer sink;
    private UUID selfId;

    @BeforeEach
    void setUp() throws Exception {
        received.clear();
        localStorageService.init();

        sink = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        sink.createContext("/hook/", ex -> {
            String name = ex.getRequestURI().getPath().substring("/hook/".length());
            String body = new String(ex.getRequestBody().readAllBytes(), StandardCharsets.UTF_8);
            received.add(new Received(
                    name,
                    ex.getRequestHeaders().getFirst("X-Vault-Event"),
                    ex.getRequestHeaders().getFirst("X-Vault-Signature"),
                    body));
            ex.sendResponseHeaders(200, -1);
            ex.close();
        });
        sink.start();

        peer2 = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        ConcurrentHashMap<String, byte[]> store = new ConcurrentHashMap<>();
        peer2.createContext("/internal/", ex -> {
            String path = ex.getRequestURI().getPath();
            String query = ex.getRequestURI().getRawQuery() != null ? ex.getRequestURI().getRawQuery() : "";
            String key = Arrays.stream(query.split("&")).filter(p -> p.startsWith("key="))
                    .map(p -> URLDecoder.decode(p.substring(4), StandardCharsets.UTF_8)).findFirst().orElse("default");
            String ver = Arrays.stream(query.split("&")).filter(p -> p.startsWith("version="))
                    .map(p -> p.substring(8)).findFirst().orElse("1");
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

        selfId = nodeRegistryService.getSelfNodeId();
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
        if (peer2 != null) peer2.stop(0);
        if (sink != null) sink.stop(0);
    }

    @Test
    void transactionalOutboxRespectsTenantEventFilterLeaderOnlyAndCrashRecovery() throws Exception {
        String apiKey = TestEphemeralCredentials.clientKey();
        Tenant tenantA = platformService.createTenant("hook-alpha", "Alpha", "pro", 10_000_000L);
        Tenant tenantB = platformService.createTenant("hook-beta", "Beta", "pro", 10_000_000L);

        S3Bucket bucketA = new S3Bucket();
        bucketA.setName("alpha-files");
        bucketA.setTenantId(tenantA.getId());
        bucketA.setCreatedAt(OffsetDateTime.now());
        s3BucketRepository.saveAndFlush(bucketA);

        int sinkPort = sink.getAddress().getPort();
        var hookA = webhookService.createWebhook(
                tenantA.getId(), "alpha-hook", "http://127.0.0.1:" + sinkPort + "/hook/alpha",
                List.of("OBJECT_PUT", "OBJECT_DELETE", "OBJECT_RESTORE", "SHARE_LINK_CREATE", "SHARE_LINK_REVOKE"));
        var hookB = webhookService.createWebhook(
                tenantB.getId(), "beta-hook", "http://127.0.0.1:" + sinkPort + "/hook/beta",
                List.of("*"));
        var hookDelOnly = webhookService.createWebhook(
                null, "global-del", "http://127.0.0.1:" + sinkPort + "/hook/global-del",
                List.of("OBJECT_DELETE"));

        // 1. Upload into alpha-files -> exactly 1 PENDING row (alpha-hook only)
        HttpResponse<String> put = http.send(HttpRequest.newBuilder()
                .uri(URI.create("http://127.0.0.1:" + port + "/api/v1/objects?key=alpha-files/hello.txt"))
                .header("X-API-Key", apiKey)
                .header("Content-Type", "text/plain")
                .PUT(HttpRequest.BodyPublishers.ofString("hello-webhooks")).build(), HttpResponse.BodyHandlers.ofString());
        assertEquals(201, put.statusCode(), put.body());

        assertEquals(1, webhookService.listDeliveries(hookA.id(), 10).size());
        assertEquals(0, webhookService.listDeliveries(hookB.id(), 10).size());
        assertEquals(0, webhookService.listDeliveries(hookDelOnly.id(), 10).size());

        // 2. Non-leader MUST NOT dispatch
        nodeState.setLeaderId(UUID.fromString("22222222-2222-2222-2222-222222222222"), 11L);
        webhookService.retryDueDeliveries();
        assertTrue(received.isEmpty(), "Non-leader must not send webhook deliveries");

        // 3. Leader dispatches exactly once with valid HMAC signature
        nodeState.setLeaderId(selfId, 12L);
        webhookService.retryDueDeliveries();
        webhookService.retryDueDeliveries();
        assertEquals(1, received.size());
        Received r = received.get(0);
        assertEquals("alpha", r.hookName());
        assertEquals("OBJECT_PUT", r.event());
        assertNotNull(r.signature());
        long ts = Long.parseLong(r.signature().split(",")[0].substring(2));
        assertEquals(WebhookService.computeSignatureHeader(hookA.signingSecret(), ts, r.body()), r.signature());

        // 4. Simulate mid-delivery leader crash (expired SENDING lease) -> new leader recovers and delivers
        WebhookDelivery crashed = new WebhookDelivery();
        crashed.setId(UUID.randomUUID());
        crashed.setWebhookId(hookA.id());
        crashed.setEventType("OBJECT_PUT");
        crashed.setPayloadJson("{\"event\":\"OBJECT_PUT\",\"recovered\":true}");
        crashed.setStatus("SENDING");
        crashed.setAttempts(0);
        crashed.setCreatedAt(OffsetDateTime.now().minusMinutes(5));
        crashed.setNextAttemptAt(OffsetDateTime.now().minusSeconds(5));
        deliveryRepository.saveAndFlush(crashed);
        webhookService.retryDueDeliveries();
        assertEquals(2, received.size());
        assertEquals("DELIVERED", deliveryRepository.findById(crashed.getId()).orElseThrow().getStatus());

        // 5. Share link + delete honor tenant & event filters
        HttpResponse<String> share = http.send(HttpRequest.newBuilder()
                .uri(URI.create("http://127.0.0.1:" + port + "/api/v1/shares"))
                .header("X-API-Key", apiKey)
                .header("Content-Type", "application/json")
                .POST(HttpRequest.BodyPublishers.ofString("{\"objectId\":\"alpha-files/hello.txt\",\"ttlSeconds\":300}"))
                .build(), HttpResponse.BodyHandlers.ofString());
        assertEquals(201, share.statusCode(), share.body());

        // Re-sync DB leader term 12 before DELETE fencing check
        ElectionState es = electionStateRepository.findById(1).orElseThrow();
        es.setLeaderId(selfId);
        es.setCurrentTerm(12L);
        es.setLeaseExpires(OffsetDateTime.now().plusMinutes(5));
        electionStateRepository.saveAndFlush(es);

        HttpResponse<String> del = http.send(HttpRequest.newBuilder()
                .uri(URI.create("http://127.0.0.1:" + port + "/api/v1/objects?key=alpha-files/hello.txt"))
                .header("X-API-Key", apiKey)
                .DELETE().build(), HttpResponse.BodyHandlers.ofString());
        assertEquals(204, del.statusCode(), del.body());

        webhookService.retryDueDeliveries();
        assertTrue(received.stream().anyMatch(x -> x.hookName().equals("alpha") && x.event().equals("SHARE_LINK_CREATE")));
        assertTrue(received.stream().anyMatch(x -> x.hookName().equals("alpha") && x.event().equals("OBJECT_DELETE")));
        assertTrue(received.stream().anyMatch(x -> x.hookName().equals("global-del") && x.event().equals("OBJECT_DELETE")));
        assertFalse(received.stream().anyMatch(x -> x.hookName().equals("beta")));
    }
}
