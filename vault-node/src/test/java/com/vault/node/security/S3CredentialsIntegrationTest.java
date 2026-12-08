package com.vault.node.security;

import com.vault.node.TestEphemeralCredentials;
import com.vault.node.election.HeartbeatService;
import com.vault.node.service.S3CredentialService;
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
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.test.context.ContextConfiguration;

import java.nio.charset.StandardCharsets;
import java.util.List;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.*;

@SpringBootTest(
        webEnvironment = SpringBootTest.WebEnvironment.RANDOM_PORT,
        properties = {
                "spring.datasource.url=jdbc:h2:mem:vault_s3_creds_test;MODE=PostgreSQL;NON_KEYWORDS=KEY;DB_CLOSE_DELAY=-1",
                "spring.datasource.username=sa",
                "spring.datasource.driver-class-name=org.h2.Driver",
                "spring.flyway.enabled=false",
                "spring.jpa.hibernate.ddl-auto=create-drop",
                "spring.task.scheduling.enabled=false",
                "vault.node.id=11111111-1111-1111-1111-111111111111",
                "vault.node.address=127.0.0.1:8081",
                "vault.node.data-dir=${java.io.tmpdir}/vault-s3-creds-test-data",
                "vault.security.api-keys=bootstrap-admin-s3-creds-0123456789abcdef"
        }
)
@ContextConfiguration(initializers = TestEphemeralCredentials.class)
class S3CredentialsIntegrationTest {

    private static final String BOOTSTRAP_ADMIN_KEY = "bootstrap-admin-s3-creds-0123456789abcdef";

    @Autowired
    private TestRestTemplate restTemplate;

    @Autowired
    private JdbcTemplate jdbcTemplate;

    @Autowired
    private S3CredentialService s3CredentialService;

    @MockBean
    private HeartbeatService heartbeatService;

    @Test
    @SuppressWarnings("unchecked")
    void adminLifecycleEncryptsSecretWithAesGcmHidesOnListAndRevokesImmediately() {
        HttpHeaders adminHeaders = new HttpHeaders();
        adminHeaders.set("X-API-Key", BOOTSTRAP_ADMIN_KEY);
        adminHeaders.setContentType(MediaType.APPLICATION_JSON);

        // 1. Non-admin API key must be rejected with 403
        ResponseEntity<Map> writeKeyResp = restTemplate.exchange(
                "/api/v1/admin/keys",
                HttpMethod.POST,
                new HttpEntity<>(Map.of("name", "non-admin-writer", "scopes", List.of("read", "write")), adminHeaders),
                Map.class);
        assertEquals(HttpStatus.CREATED, writeKeyResp.getStatusCode());
        String writerKey = (String) writeKeyResp.getBody().get("key");

        HttpHeaders writerHeaders = new HttpHeaders();
        writerHeaders.set("X-API-Key", writerKey);
        writerHeaders.setContentType(MediaType.APPLICATION_JSON);
        ResponseEntity<Map> forbiddenResp = restTemplate.exchange(
                "/api/v1/admin/s3-credentials",
                HttpMethod.POST,
                new HttpEntity<>(Map.of("name", "forbidden", "scopes", List.of("read")), writerHeaders),
                Map.class);
        assertEquals(HttpStatus.FORBIDDEN, forbiddenResp.getStatusCode());

        // 2. Admin creates S3 credential; secret is shown once
        ResponseEntity<Map> createResp = restTemplate.exchange(
                "/api/v1/admin/s3-credentials",
                HttpMethod.POST,
                new HttpEntity<>(Map.of("name", "app-s3-client", "scopes", List.of("read", "write")), adminHeaders),
                Map.class);
        assertEquals(HttpStatus.CREATED, createResp.getStatusCode(),
                "Expected 201 Created for S3 credential creation");
        Map<String, Object> created = createResp.getBody();
        assertNotNull(created);
        String accessKeyId = (String) created.get("accessKeyId");
        String secretAccessKey = (String) created.get("secretAccessKey");
        String keyId = (String) created.get("keyId");
        assertNotNull(accessKeyId);
        assertFalse(accessKeyId.isBlank());
        assertNotNull(secretAccessKey);
        assertTrue(secretAccessKey.length() >= 32, "Generated S3 secret must be high entropy");
        assertNotNull(keyId);
        assertEquals("app-s3-client", created.get("name"));

        // 3. Stored DB row must hold ciphertext (AES-256-GCM: >= 12-byte IV + ciphertext + 16-byte tag), never plaintext
        Map<String, Object> row = jdbcTemplate.queryForMap(
                "SELECT access_key_id, secret_encrypted, key_id, name, revoked_at FROM s3_credentials WHERE access_key_id = ?",
                accessKeyId);
        byte[] encryptedBytes = (byte[]) row.get("secret_encrypted");
        assertNotNull(encryptedBytes);
        assertTrue(encryptedBytes.length > secretAccessKey.getBytes(StandardCharsets.UTF_8).length + 20,
                "Expected IV + ciphertext + GCM auth tag");
        String encryptedAsUtf8 = new String(encryptedBytes, StandardCharsets.ISO_8859_1);
        assertFalse(encryptedAsUtf8.contains(secretAccessKey),
                "Database ciphertext must never contain plaintext S3 secret");
        assertEquals(keyId, row.get("key_id"));
        assertNull(row.get("revoked_at"));

        // 4. GET list returns summary without exposing secretAccessKey
        ResponseEntity<String> listResp = restTemplate.exchange(
                "/api/v1/admin/s3-credentials",
                HttpMethod.GET,
                new HttpEntity<>(adminHeaders),
                String.class);
        assertEquals(HttpStatus.OK, listResp.getStatusCode());
        String listBody = listResp.getBody();
        assertNotNull(listBody);
        assertTrue(listBody.contains(accessKeyId));
        assertFalse(listBody.contains(secretAccessKey), "List endpoint must never return secretAccessKey");
        assertFalse(listBody.contains("secretEncrypted"), "List endpoint must not leak encrypted bytes");

        // 4b. Service decrypts active credential cleanly
        var resolved = s3CredentialService.resolveActiveCredential(accessKeyId).orElseThrow();
        assertEquals(secretAccessKey, resolved.secretAccessKey());
        assertTrue(resolved.scopes().contains("read"));
        assertTrue(resolved.scopes().contains("write"));

        // 5. Revoke immediately sets revoked_at and returns 204
        ResponseEntity<Void> revokeResp = restTemplate.exchange(
                "/api/v1/admin/s3-credentials/" + accessKeyId,
                HttpMethod.DELETE,
                new HttpEntity<>(adminHeaders),
                Void.class);
        assertEquals(HttpStatus.NO_CONTENT, revokeResp.getStatusCode());

        assertTrue(s3CredentialService.resolveActiveCredential(accessKeyId).isEmpty(),
                "Revoked S3 credential must stop authenticating immediately");

        // Deleting an unknown accessKeyId returns 404
        ResponseEntity<Map> missingResp = restTemplate.exchange(
                "/api/v1/admin/s3-credentials/NONEXISTENTKEY000000",
                HttpMethod.DELETE,
                new HttpEntity<>(adminHeaders),
                Map.class);
        assertEquals(HttpStatus.NOT_FOUND, missingResp.getStatusCode());

        // 6. Tampered GCM ciphertext must fail decryption rather than returning corrupt key
        ResponseEntity<Map> secondResp = restTemplate.exchange(
                "/api/v1/admin/s3-credentials",
                HttpMethod.POST,
                new HttpEntity<>(Map.of("name", "tamper-check", "scopes", List.of("read")), adminHeaders),
                Map.class);
        assertEquals(HttpStatus.CREATED, secondResp.getStatusCode());
        String secondAccessKeyId = (String) secondResp.getBody().get("accessKeyId");
        byte[] origCipher = jdbcTemplate.queryForObject(
                "SELECT secret_encrypted FROM s3_credentials WHERE access_key_id = ?",
                byte[].class,
                secondAccessKeyId);
        assertNotNull(origCipher);
        origCipher[origCipher.length - 1] ^= 0x01;
        jdbcTemplate.update("UPDATE s3_credentials SET secret_encrypted = ? WHERE access_key_id = ?",
                origCipher, secondAccessKeyId);
        assertThrows(IllegalStateException.class,
                () -> s3CredentialService.resolveActiveCredential(secondAccessKeyId));
    }
}
