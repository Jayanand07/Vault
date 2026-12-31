package com.vault.node;

import com.vault.common.model.DurabilityTier;
import com.vault.common.model.NodeStatus;
import com.vault.common.util.ChecksumUtil;
import com.vault.node.election.HeartbeatService;
import com.vault.node.election.NodeState;
import com.vault.node.model.ElectionState;
import com.vault.node.model.Node;
import com.vault.node.model.ObjectMeta;
import com.vault.node.model.S3Bucket;
import com.vault.node.model.Tenant;
import com.vault.node.repository.ElectionStateRepository;
import com.vault.node.repository.NodeRepository;
import com.vault.node.repository.S3BucketRepository;
import com.vault.node.security.EnvelopeCipher;
import com.vault.node.security.VaultTransitKmsProvider;
import com.vault.node.service.LocalStorageService;
import com.vault.node.service.MetadataService;
import com.vault.node.service.NodeRegistryService;
import com.vault.node.service.PlatformService;
import com.vault.node.service.WebhookService;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.EnabledIfEnvironmentVariable;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.test.mock.mockito.MockBean;
import org.springframework.test.context.ContextConfiguration;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;
import org.springframework.test.context.TestPropertySource;

import java.io.ByteArrayInputStream;
import java.io.InputStream;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.time.OffsetDateTime;
import java.util.UUID;

import static org.junit.jupiter.api.Assertions.*;

/**
 * Live integration test against a real HashiCorp Vault Transit Secrets Engine container
 * ({@code VAULT_IT_KMS_ADDR} and {@code VAULT_IT_KMS_TOKEN}). Verifies per-tenant CMEK isolation:
 * disabling Tenant A's Transit key renders ONLY Tenant A's files unreadable while Tenant B stays readable.
 */
@EnabledIfEnvironmentVariable(named = "VAULT_IT_KMS_ADDR", matches = ".+")
@SpringBootTest(webEnvironment = SpringBootTest.WebEnvironment.NONE)
@ContextConfiguration(initializers = TestEphemeralCredentials.class)
@TestPropertySource(properties = {
        "spring.datasource.url=jdbc:h2:mem:vault_pr34_cmek;MODE=PostgreSQL;NON_KEYWORDS=KEY;DATABASE_TO_LOWER=TRUE;DB_CLOSE_DELAY=-1",
        "spring.datasource.driver-class-name=org.h2.Driver",
        "spring.jpa.database-platform=org.hibernate.dialect.H2Dialect",
        "spring.flyway.enabled=false",
        "spring.jpa.hibernate.ddl-auto=create-drop",
        "spring.task.scheduling.enabled=false",
        "vault.encryption.enabled=true",
        "vault.encryption.provider=vault-transit",
        "vault.encryption.kms.mount=transit",
        "vault.encryption.kms.default-key-name=vault-default",
        "vault.encryption.kms.allow-insecure-http=true",
        "vault.node.data-dir=${java.io.tmpdir}/vault-pr34-cmek-test"
})
class VaultTransitLiveContainerTest {

    @DynamicPropertySource
    static void registerVaultKms(DynamicPropertyRegistry registry) {
        registry.add("vault.encryption.kms.address", () -> System.getenv("VAULT_IT_KMS_ADDR"));
        registry.add("vault.encryption.kms.token", () -> System.getenv("VAULT_IT_KMS_TOKEN"));
    }

    @Autowired private com.vault.node.security.KeyManagementProvider kmsProvider;
    @Autowired private LocalStorageService localStorageService;
    @Autowired private MetadataService metadataService;
    @Autowired private PlatformService platformService;
    @Autowired private WebhookService webhookService;
    @Autowired private S3BucketRepository s3BucketRepository;
    @Autowired private NodeRepository nodeRepository;
    @Autowired private ElectionStateRepository electionStateRepository;
    @Autowired private NodeRegistryService nodeRegistryService;
    @Autowired private NodeState nodeState;
    @MockBean private HeartbeatService heartbeatService;

    private final HttpClient http = HttpClient.newHttpClient();

    @BeforeEach
    void setUp() throws Exception {
        localStorageService.init();
        UUID selfId = nodeRegistryService.getSelfNodeId();
        Node self = nodeRepository.findById(selfId).orElseGet(Node::new);
        self.setNodeId(selfId);
        self.setAddress("127.0.0.1:8080");
        self.setStatus(NodeStatus.UP);
        self.setLastHeartbeat(OffsetDateTime.now());
        nodeRepository.save(self);

        ElectionState es = electionStateRepository.findById(1).orElseGet(ElectionState::new);
        es.setId(1);
        es.setLeaderId(selfId);
        es.setCurrentTerm(1L);
        es.setLeaseExpires(OffsetDateTime.now().plusMinutes(5));
        electionStateRepository.save(es);
        nodeState.setLeaderId(selfId, 1L);
    }

    @Test
    void disablingOneTenantKeyMakesOnlyThatTenantsFilesUnreadable() throws Exception {
        assertInstanceOf(VaultTransitKmsProvider.class, kmsProvider);
        assertTrue(kmsProvider.isEnabled());

        String suffix = UUID.randomUUID().toString().substring(0, 8);
        Tenant tenantA = platformService.createTenant("cmek-a-" + suffix, "Tenant A", "enterprise", null);
        Tenant tenantB = platformService.createTenant("cmek-b-" + suffix, "Tenant B", "enterprise", null);
        webhookService.updateTenantKmsKey(tenantA.getId(), "tenant-a-key");
        webhookService.updateTenantKmsKey(tenantB.getId(), "tenant-b-key");

        String bucketAName = "cmek-a-" + suffix;
        String bucketBName = "cmek-b-" + suffix;
        S3Bucket bucketA = new S3Bucket();
        bucketA.setName(bucketAName);
        bucketA.setTenantId(tenantA.getId());
        bucketA.setCreatedAt(OffsetDateTime.now());
        s3BucketRepository.saveAndFlush(bucketA);

        S3Bucket bucketB = new S3Bucket();
        bucketB.setName(bucketBName);
        bucketB.setTenantId(tenantB.getId());
        bucketB.setCreatedAt(OffsetDateTime.now());
        s3BucketRepository.saveAndFlush(bucketB);

        byte[] dataA = "confidential-tenant-a-payload".getBytes(StandardCharsets.UTF_8);
        byte[] dataB = "confidential-tenant-b-payload".getBytes(StandardCharsets.UTF_8);
        String shaA = ChecksumUtil.sha256(dataA);
        String shaB = ChecksumUtil.sha256(dataB);

        String keyA = bucketAName + "/secret.txt";
        String keyB = bucketBName + "/secret.txt";

        long verA = metadataService.claimVersion(keyA, dataA.length, shaA, 1L, DurabilityTier.STANDARD);
        localStorageService.store(keyA, verA, new ByteArrayInputStream(dataA));
        metadataService.commitVersion(keyA, verA);

        long verB = metadataService.claimVersion(keyB, dataB.length, shaB, 1L, DurabilityTier.STANDARD);
        localStorageService.store(keyB, verB, new ByteArrayInputStream(dataB));
        metadataService.commitVersion(keyB, verB);

        // Verify PostgreSQL metadata AND on-disk VLTENC01 headers record tenant-specific keys
        ObjectMeta metaA = metadataService.findLatestActive(keyA);
        ObjectMeta metaB = metadataService.findLatestActive(keyB);
        assertEquals("tenant-a-key", metaA.getKmsKeyId());
        assertEquals("tenant-b-key", metaB.getKmsKeyId());

        Path pathA = localStorageService.getFilePath(keyA, verA);
        Path pathB = localStorageService.getFilePath(keyB, verB);
        assertTrue(EnvelopeCipher.isEncryptedFile(pathA));
        assertTrue(EnvelopeCipher.isEncryptedFile(pathB));
        assertEquals("tenant-a-key", EnvelopeCipher.readKekId(pathA));
        assertEquals("tenant-b-key", EnvelopeCipher.readKekId(pathB));

        // Both decrypt cleanly before key revocation
        try (InputStream inA = localStorageService.openVerifiedStream(keyA, verA, shaA, dataA.length);
             InputStream inB = localStorageService.openVerifiedStream(keyB, verB, shaB, dataB.length)) {
            assertArrayEquals(dataA, inA.readAllBytes());
            assertArrayEquals(dataB, inB.readAllBytes());
        }

        // Rotate tenant-a-key and raise min_decryption_version to 2 (revokes v1 decryption in real HashiCorp Vault)
        String addr = System.getenv("VAULT_IT_KMS_ADDR").replaceAll("/+$", "");
        String token = System.getenv("VAULT_IT_KMS_TOKEN");
        HttpResponse<String> rotate = http.send(HttpRequest.newBuilder(
                        URI.create(addr + "/v1/transit/keys/tenant-a-key/rotate"))
                .header("X-Vault-Token", token)
                .POST(HttpRequest.BodyPublishers.noBody()).build(), HttpResponse.BodyHandlers.ofString());
        assertTrue(rotate.statusCode() == 200 || rotate.statusCode() == 204, "Rotate failed: " + rotate.statusCode() + " " + rotate.body());

        HttpResponse<String> disableV1 = http.send(HttpRequest.newBuilder(
                        URI.create(addr + "/v1/transit/keys/tenant-a-key/config"))
                .header("X-Vault-Token", token)
                .header("Content-Type", "application/json")
                .POST(HttpRequest.BodyPublishers.ofString("{\"min_decryption_version\":2}"))
                .build(), HttpResponse.BodyHandlers.ofString());
        assertTrue(disableV1.statusCode() == 200 || disableV1.statusCode() == 204,
                "Config update failed: " + disableV1.statusCode() + " " + disableV1.body());

        // Tenant A file MUST now be unreadable; Tenant B file MUST remain readable with exact bytes
        assertThrows(LocalStorageService.CorruptReplicaException.class,
                () -> localStorageService.openVerifiedStream(keyA, verA, shaA, dataA.length));

        try (InputStream inB = localStorageService.openVerifiedStream(keyB, verB, shaB, dataB.length)) {
            assertArrayEquals(dataB, inB.readAllBytes());
        }
    }
}
