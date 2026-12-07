package com.vault.node.security;

import com.vault.node.TestEphemeralCredentials;
import com.vault.node.election.HeartbeatService;
import com.vault.node.model.ApiKey;
import com.vault.node.repository.ApiKeyRepository;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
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
import org.springframework.test.context.ContextConfiguration;

import java.util.List;
import java.util.Map;
import java.util.UUID;

import static org.junit.jupiter.api.Assertions.*;

@SpringBootTest(
        webEnvironment = SpringBootTest.WebEnvironment.RANDOM_PORT,
        properties = {
                "spring.datasource.url=jdbc:h2:mem:vault_apikey_store_test;MODE=PostgreSQL;NON_KEYWORDS=KEY;DB_CLOSE_DELAY=-1",
                "spring.datasource.username=sa",
                "spring.datasource.driver-class-name=org.h2.Driver",
                "spring.flyway.enabled=false",
                "spring.jpa.hibernate.ddl-auto=create-drop",
                "spring.task.scheduling.enabled=false",
                "vault.node.id=11111111-1111-1111-1111-111111111111",
                "vault.node.address=127.0.0.1:8081",
                "vault.node.data-dir=${java.io.tmpdir}/vault-apikey-test-data",
                "vault.security.api-keys=bootstrap-admin-key-0123456789abcdef"
        }
)
@ContextConfiguration(initializers = TestEphemeralCredentials.class)
class ApiKeyStoreIntegrationTest {

    private static final String BOOTSTRAP_ADMIN_KEY = "bootstrap-admin-key-0123456789abcdef";

    @Autowired
    private TestRestTemplate restTemplate;

    @Autowired
    private ApiKeyRepository apiKeyRepository;

    @MockBean
    private HeartbeatService heartbeatService;

    @BeforeEach
    void cleanDb() {
        apiKeyRepository.deleteAll();
    }

    @Test
    @SuppressWarnings("unchecked")
    void adminCreatesHashedScopedKeyEnforcesScopesAndRevokesImmediately() {
        // 1. Bootstrap admin creates a read-only DB API key
        HttpHeaders adminHeaders = new HttpHeaders();
        adminHeaders.set("X-API-Key", BOOTSTRAP_ADMIN_KEY);
        adminHeaders.setContentType(MediaType.APPLICATION_JSON);

        ResponseEntity<Map> createReadResp = restTemplate.exchange(
                "/api/v1/admin/keys",
                HttpMethod.POST,
                new HttpEntity<>(Map.of("name", "reader-service", "scopes", List.of("read")), adminHeaders),
                Map.class);
        assertEquals(HttpStatus.CREATED, createReadResp.getStatusCode());
        Map<String, Object> body = createReadResp.getBody();
        assertNotNull(body);
        UUID keyId = UUID.fromString((String) body.get("id"));
        String rawReadKey = (String) body.get("key");
        assertNotNull(rawReadKey);
        assertFalse(rawReadKey.isBlank());
        assertEquals("reader-service", body.get("name"));

        // Verify key is stored as salted SHA-256 hash, never plaintext
        ApiKey stored = apiKeyRepository.findById(keyId).orElseThrow();
        assertNotEquals(rawReadKey, stored.getKeyHash());
        assertFalse(stored.getKeyHash().contains(rawReadKey), "Database must never store plaintext API key");
        assertTrue(stored.getKeyHash().startsWith("v1$"), "Expected salted SHA-256 format");
        assertNull(stored.getRevokedAt());
        assertNull(stored.getLastUsedAt());

        // 2. Read-only key succeeds on read paths (/api/v1/cluster/status) and updates lastUsedAt
        HttpHeaders readerHeaders = new HttpHeaders();
        readerHeaders.set("X-API-Key", rawReadKey);
        ResponseEntity<Map> clusterStatusResp = restTemplate.exchange(
                "/api/v1/cluster/status",
                HttpMethod.GET,
                new HttpEntity<>(readerHeaders),
                Map.class);
        assertEquals(HttpStatus.OK, clusterStatusResp.getStatusCode());
        ApiKey used = apiKeyRepository.findById(keyId).orElseThrow();
        assertNotNull(used.getLastUsedAt(), "Successful auth must record last_used_at");

        // 3. Read-only key is rejected (403 Forbidden) on write & admin endpoints
        ResponseEntity<String> writeAttempt = restTemplate.exchange(
                "/api/v1/objects?key=forbidden/write.txt",
                HttpMethod.PUT,
                new HttpEntity<>("data".getBytes(), readerHeaders),
                String.class);
        assertEquals(HttpStatus.FORBIDDEN, writeAttempt.getStatusCode());

        readerHeaders.setContentType(MediaType.APPLICATION_JSON);
        ResponseEntity<String> adminAttempt = restTemplate.exchange(
                "/api/v1/admin/keys",
                HttpMethod.POST,
                new HttpEntity<>(Map.of("name", "escalate", "scopes", List.of("admin")), readerHeaders),
                String.class);
        assertEquals(HttpStatus.FORBIDDEN, adminAttempt.getStatusCode());

        // 4. Admin revokes the key via DELETE /api/v1/admin/keys/{id}
        ResponseEntity<Void> revokeResp = restTemplate.exchange(
                "/api/v1/admin/keys/" + keyId,
                HttpMethod.DELETE,
                new HttpEntity<>(adminHeaders),
                Void.class);
        assertEquals(HttpStatus.NO_CONTENT, revokeResp.getStatusCode());
        assertNotNull(apiKeyRepository.findById(keyId).orElseThrow().getRevokedAt());

        // 5. Revocation takes effect immediately on the very next request
        ResponseEntity<String> postRevokeResp = restTemplate.exchange(
                "/api/v1/cluster/status",
                HttpMethod.GET,
                new HttpEntity<>(readerHeaders),
                String.class);
        assertEquals(HttpStatus.UNAUTHORIZED, postRevokeResp.getStatusCode(),
                "Revoked API key must be rejected immediately on next request");
    }

    @Test
    @SuppressWarnings("unchecked")
    void adminScopedDbKeyCanManageOtherKeys() {
        HttpHeaders bootstrapHeaders = new HttpHeaders();
        bootstrapHeaders.set("X-API-Key", BOOTSTRAP_ADMIN_KEY);
        bootstrapHeaders.setContentType(MediaType.APPLICATION_JSON);

        ResponseEntity<Map> createdAdmin = restTemplate.exchange(
                "/api/v1/admin/keys",
                HttpMethod.POST,
                new HttpEntity<>(Map.of("name", "ops-admin", "scopes", List.of("admin")), bootstrapHeaders),
                Map.class);
        assertEquals(HttpStatus.CREATED, createdAdmin.getStatusCode());
        String opsAdminKey = (String) createdAdmin.getBody().get("key");

        HttpHeaders opsHeaders = new HttpHeaders();
        opsHeaders.set("X-API-Key", opsAdminKey);
        opsHeaders.setContentType(MediaType.APPLICATION_JSON);

        ResponseEntity<Map> createdWriter = restTemplate.exchange(
                "/api/v1/admin/keys",
                HttpMethod.POST,
                new HttpEntity<>(Map.of("name", "writer-bot", "scopes", List.of("read", "write")), opsHeaders),
                Map.class);
        assertEquals(HttpStatus.CREATED, createdWriter.getStatusCode());

        ResponseEntity<List> listResp = restTemplate.exchange(
                "/api/v1/admin/keys",
                HttpMethod.GET,
                new HttpEntity<>(opsHeaders),
                List.class);
        assertEquals(HttpStatus.OK, listResp.getStatusCode());
        assertEquals(2, listResp.getBody().size());
    }
}
