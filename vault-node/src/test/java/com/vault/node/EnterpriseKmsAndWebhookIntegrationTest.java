package com.vault.node;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.sun.net.httpserver.HttpServer;
import com.vault.node.election.HeartbeatService;
import com.vault.node.security.VaultTransitKmsProvider;
import com.vault.node.service.WebhookService;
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
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.util.Base64;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicReference;

import static org.junit.jupiter.api.Assertions.*;

@SpringBootTest(webEnvironment = SpringBootTest.WebEnvironment.RANDOM_PORT)
@ContextConfiguration(initializers = TestEphemeralCredentials.class)
@TestPropertySource(properties = {
        "spring.datasource.url=jdbc:h2:mem:vault_v19_kms_webhooks;MODE=PostgreSQL;NON_KEYWORDS=KEY;DATABASE_TO_LOWER=TRUE;DB_CLOSE_DELAY=-1",
        "spring.datasource.driver-class-name=org.h2.Driver",
        "spring.jpa.database-platform=org.hibernate.dialect.H2Dialect",
        "spring.flyway.enabled=false",
        "spring.jpa.hibernate.ddl-auto=create-drop",
        "spring.task.scheduling.enabled=false",
        "vault.webhooks.allow-private-targets=true",
        "vault.node.data-dir=${java.io.tmpdir}/vault-v19-kms-webhooks-test"
})
class EnterpriseKmsAndWebhookIntegrationTest {

    @LocalServerPort
    private int port;

    @MockBean
    private HeartbeatService heartbeatService;

    @Autowired
    private ObjectMapper mapper;

    private final HttpClient http = HttpClient.newHttpClient();
    private HttpServer mockServer;
    private String receiverBaseUrl;
    private final AtomicReference<String> receivedBody = new AtomicReference<>();
    private final AtomicReference<String> receivedSig = new AtomicReference<>();
    private final AtomicInteger receiverStatus = new AtomicInteger(200);
    private final String runtimeTransitToken = TestEphemeralCredentials.freshHex32();
    private final AtomicReference<String> lastWrappedCipher = new AtomicReference<>();

    @BeforeEach
    void setUp() throws Exception {
        mockServer = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        mockServer.createContext("/webhook", ex -> {
            receivedBody.set(new String(ex.getRequestBody().readAllBytes(), StandardCharsets.UTF_8));
            receivedSig.set(ex.getRequestHeaders().getFirst("X-Vault-Signature"));
            ex.sendResponseHeaders(receiverStatus.get(), -1);
            ex.close();
        });
        mockServer.createContext("/v1/transit/encrypt/vault-kek", ex -> {
            if (!runtimeTransitToken.equals(ex.getRequestHeaders().getFirst("X-Vault-Token"))) {
                ex.sendResponseHeaders(403, -1);
                ex.close();
                return;
            }
            JsonNode req = mapper.readTree(ex.getRequestBody().readAllBytes());
            String token = "vault:v1:" + Base64.getEncoder().encodeToString(
                    (req.path("context").asText("") + "|" + req.path("plaintext").asText()).getBytes(StandardCharsets.UTF_8));
            lastWrappedCipher.set(token);
            byte[] json = ("{\"data\":{\"ciphertext\":\"" + token + "\"}}").getBytes(StandardCharsets.UTF_8);
            ex.getResponseHeaders().set("Content-Type", "application/json");
            ex.sendResponseHeaders(200, json.length);
            ex.getResponseBody().write(json);
            ex.close();
        });
        mockServer.createContext("/v1/transit/decrypt/vault-kek", ex -> {
            if (!runtimeTransitToken.equals(ex.getRequestHeaders().getFirst("X-Vault-Token"))) {
                ex.sendResponseHeaders(403, -1);
                ex.close();
                return;
            }
            JsonNode req = mapper.readTree(ex.getRequestBody().readAllBytes());
            String ct = req.path("ciphertext").asText("");
            String raw = new String(Base64.getDecoder().decode(ct.substring("vault:v1:".length())), StandardCharsets.UTF_8);
            String expectedCtx = req.path("context").asText("");
            if (!raw.startsWith(expectedCtx + "|")) {
                ex.sendResponseHeaders(400, -1);
                ex.close();
                return;
            }
            String pt = raw.substring(expectedCtx.length() + 1);
            byte[] json = ("{\"data\":{\"plaintext\":\"" + pt + "\"}}").getBytes(StandardCharsets.UTF_8);
            ex.getResponseHeaders().set("Content-Type", "application/json");
            ex.sendResponseHeaders(200, json.length);
            ex.getResponseBody().write(json);
            ex.close();
        });
        mockServer.start();
        receiverBaseUrl = "http://127.0.0.1:" + mockServer.getAddress().getPort();
    }

    @AfterEach
    void tearDown() {
        if (mockServer != null) {
            mockServer.stop(0);
        }
    }

    @Test
    void ssrfGuardBlocksPrivateLoopbackMetadataAndHttpTargets() {
        assertThrows(IllegalArgumentException.class,
                () -> WebhookService.validateTargetUrl("http://example.com/hook", false));
        assertThrows(IllegalArgumentException.class,
                () -> WebhookService.validateTargetUrl("https://127.0.0.1/hook", false));
        assertThrows(IllegalArgumentException.class,
                () -> WebhookService.validateTargetUrl("https://169.254.169.254/latest/meta-data", false));
        assertThrows(IllegalArgumentException.class,
                () -> WebhookService.validateTargetUrl("https://10.0.0.5/hook", false));
    }

    @Test
    void vaultTransitKmsWrapsUnwrapsWithAadAndRejectsInsecureHttp() {
        assertThrows(IllegalStateException.class,
                () -> new VaultTransitKmsProvider(true, receiverBaseUrl, "transit", "vault-kek", runtimeTransitToken, null, false));

        VaultTransitKmsProvider kms = new VaultTransitKmsProvider(
                true, receiverBaseUrl, "transit", "vault-kek", runtimeTransitToken, null, true);
        byte[] dek = "0123456789abcdef0123456789abcdef".getBytes(StandardCharsets.UTF_8);
        byte[] aad = "tenant-1:obj-1".getBytes(StandardCharsets.UTF_8);
        byte[] wrapped = kms.wrapDek("vault-kek", dek, aad);
        assertArrayEquals(dek, kms.unwrapDek("vault-kek", wrapped, aad));
        assertThrows(IllegalStateException.class,
                () -> kms.unwrapDek("vault-kek", wrapped, "wrong-aad".getBytes(StandardCharsets.UTF_8)));

        VaultTransitKmsProvider badAuth = new VaultTransitKmsProvider(
                true, receiverBaseUrl, "transit", "vault-kek", TestEphemeralCredentials.freshHex32(), null, true);
        assertThrows(IllegalStateException.class, () -> badAuth.wrapDek("vault-kek", dek, aad));
    }

    @Test
    void webhookCrudSignedDeliveryRetryBackoffAndTenantCmekWorkEndToEnd() throws Exception {
        String adminKey = TestEphemeralCredentials.clientKey();

        // 1. Register tenant and assign CMEK key alias
        HttpResponse<String> tenantResp = send("POST", "/api/v1/admin/tenants", adminKey,
                "{\"slug\":\"byok-inc\",\"name\":\"BYOK Inc\",\"planTier\":\"enterprise\"}");
        assertEquals(201, tenantResp.statusCode(), tenantResp.body());
        String tenantId = mapper.readTree(tenantResp.body()).get("id").asText();

        HttpResponse<String> cmekResp = send("PUT", "/api/v1/admin/tenants/" + tenantId + "/kms-key", adminKey,
                "{\"kmsKeyAlias\":\"arn:aws:kms:us-east-1:000000000000:key/tenant-cmek\"}");
        assertEquals(200, cmekResp.statusCode(), cmekResp.body());
        assertTrue(cmekResp.body().contains("tenant-cmek"));

        // 2. Create signed webhook (secret returned once)
        HttpResponse<String> createResp = send("POST", "/api/v1/admin/webhooks", adminKey,
                "{\"tenantId\":\"" + tenantId + "\",\"name\":\"audit-sink\",\"targetUrl\":\""
                        + receiverBaseUrl + "/webhook\",\"events\":[\"OBJECT_PUT\"]}");
        assertEquals(201, createResp.statusCode(), createResp.body());
        JsonNode created = mapper.readTree(createResp.body());
        String hookId = created.get("id").asText();
        String secret = created.get("signingSecret").asText();
        assertTrue(secret.startsWith("whsec_"));

        String listBody = send("GET", "/api/v1/admin/webhooks", adminKey, null).body();
        assertFalse(listBody.contains(secret), "Listing webhooks must never expose encrypted signing secrets");

        // 3. Deliver signed test event & verify HMAC signature header
        receiverStatus.set(200);
        HttpResponse<String> testOk = send("POST", "/api/v1/admin/webhooks/" + hookId + "/test", adminKey, "");
        assertEquals(200, testOk.statusCode(), testOk.body());
        assertEquals("DELIVERED", mapper.readTree(testOk.body()).get("status").asText());
        String sigHeader = receivedSig.get();
        assertNotNull(sigHeader);
        long ts = Long.parseLong(sigHeader.split(",")[0].substring(2));
        assertEquals(WebhookService.computeSignatureHeader(secret, ts, receivedBody.get()), sigHeader);

        // 4. Failed endpoint schedules retry backoff (PENDING)
        receiverStatus.set(500);
        HttpResponse<String> testFail = send("POST", "/api/v1/admin/webhooks/" + hookId + "/test", adminKey, "");
        assertEquals(200, testFail.statusCode());
        assertEquals("PENDING", mapper.readTree(testFail.body()).get("status").asText());
        assertEquals(500, mapper.readTree(testFail.body()).get("lastHttpStatus").asInt());

        // 5. Deliveries visible and delete cleans up
        assertTrue(send("GET", "/api/v1/admin/webhooks/" + hookId + "/deliveries", adminKey, null).body().contains("PENDING"));
        assertEquals(204, send("DELETE", "/api/v1/admin/webhooks/" + hookId, adminKey, null).statusCode());
    }

    private HttpResponse<String> send(String method, String path, String apiKey, String body) throws Exception {
        HttpRequest.Builder b = HttpRequest.newBuilder()
                .uri(URI.create("http://127.0.0.1:" + port + path))
                .header("X-API-Key", apiKey);
        if (body != null) {
            b.header("Content-Type", MediaType.APPLICATION_JSON_VALUE);
            b.method(method, HttpRequest.BodyPublishers.ofString(body));
        } else {
            b.method(method, HttpRequest.BodyPublishers.noBody());
        }
        return http.send(b.build(), HttpResponse.BodyHandlers.ofString());
    }
}
