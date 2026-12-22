package com.vault.node.config;

import com.vault.node.TestEphemeralCredentials;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.config.YamlPropertiesFactoryBean;
import org.springframework.boot.test.context.ConfigDataApplicationContextInitializer;
import org.springframework.boot.test.context.runner.ApplicationContextRunner;
import org.springframework.core.io.ClassPathResource;
import org.springframework.mock.env.MockEnvironment;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Properties;

import static org.junit.jupiter.api.Assertions.*;

/**
 * Regression tests for P0-10, V-13, and V-18:
 * no default secrets outside the dev profile, fail-fast ProductionSafetyCheck,
 * restricted actuator health details, and aligned Flyway dependencies.
 */
class SecurityDefaultsRegressionTest {

    private final ApplicationContextRunner contextRunner = new ApplicationContextRunner()
            .withInitializer(new ConfigDataApplicationContextInitializer())
            .withUserConfiguration(ProductionSafetyCheck.class);

    @Test
    void applicationYmlContainsNoDefaultSecretsAndRestrictsActuatorDetails() {
        YamlPropertiesFactoryBean yaml = new YamlPropertiesFactoryBean();
        yaml.setResources(new ClassPathResource("application.yml"));
        Properties props = yaml.getObject();
        assertNotNull(props, "application.yml must be readable");

        MockEnvironment env = new MockEnvironment();

        String nodeSecret = env.resolvePlaceholders(props.getProperty("vault.cluster.node-secret", ""));
        String prevNodeSecrets = env.resolvePlaceholders(props.getProperty("vault.cluster.previous-node-secrets", ""));
        String apiKeys = env.resolvePlaceholders(props.getProperty("vault.security.api-keys", ""));
        String s3MasterKey = env.resolvePlaceholders(props.getProperty("vault.s3.master-key", ""));
        String dbPassword = env.resolvePlaceholders(props.getProperty("spring.datasource.password", ""));
        String showDetails = env.resolvePlaceholders(props.getProperty("management.endpoint.health.show-details", ""));

        assertTrue(nodeSecret.isBlank(), "vault.cluster.node-secret must have no default outside dev profile");
        assertTrue(prevNodeSecrets.isBlank(), "vault.cluster.previous-node-secrets must have no plaintext default");
        assertTrue(apiKeys.isBlank(), "vault.security.api-keys must have no default outside dev profile");
        assertTrue(s3MasterKey.isBlank(), "vault.s3.master-key must have no default outside dev profile");
        assertTrue(dbPassword.isBlank(), "spring.datasource.password must have no default outside dev profile");
        assertNotEquals("always", showDetails.toLowerCase(),
                "management.endpoint.health.show-details must not default to always");
        assertEquals("when_authorized", showDetails.toLowerCase(),
                "management.endpoint.health.show-details should default to when_authorized");
    }

    @Test
    void productionSafetyCheckFailsWithoutSecretsOutsideDevProfile() {
        contextRunner.run(context -> {
            assertNotNull(context.getStartupFailure(),
                    "Node must fail fast at startup when credentials are omitted outside dev profile");
            Throwable root = context.getStartupFailure().getCause();
            assertNotNull(root);
            assertInstanceOf(IllegalStateException.class, root);
        });
    }

    @Test
    void productionSafetyCheckRejectsExposedDefaultSecretsOutsideDevProfile() {
        contextRunner
                .withPropertyValues(
                        "spring.datasource.password=vault_secret",
                        "vault.cluster.node-secret=changeme",
                        "vault.security.api-keys=vault-dev-key"
                )
                .run(context -> {
                    assertNotNull(context.getStartupFailure(),
                            "Node must reject exposed default secrets outside dev profile");
                    assertInstanceOf(IllegalStateException.class, context.getStartupFailure().getCause());
                });
    }

    @Test
    void productionSafetyCheckRejectsExposedDefaultApiKeyEvenWhenOtherSecretsSet() {
        contextRunner
                .withPropertyValues(
                        "spring.datasource.password=" + TestEphemeralCredentials.dbCredential(),
                        "vault.cluster.node-secret=" + TestEphemeralCredentials.nodeCredential(),
                        "vault.security.api-keys=" + TestEphemeralCredentials.clientKey() + ",test-key"
                )
                .run(context -> assertNotNull(context.getStartupFailure(),
                        "Node must reject exposed dev/test API keys outside dev profile"));
    }

    @Test
    void productionSafetyCheckRejectsExposedDefaultInPreviousNodeSecret() {
        contextRunner
                .withPropertyValues(
                        "spring.datasource.password=" + TestEphemeralCredentials.dbCredential(),
                        "vault.cluster.node-secret=" + TestEphemeralCredentials.nodeCredential(),
                        "vault.cluster.previous-node-secrets=changeme",
                        "vault.security.api-keys=" + TestEphemeralCredentials.clientKey(),
                        "vault.security.metadata-hmac.key=" + TestEphemeralCredentials.metadataHmacKey()
                )
                .run(context -> assertNotNull(context.getStartupFailure(),
                        "Node must reject exposed default secrets in vault.cluster.previous-node-secrets"));
    }

    @Test
    void productionSafetyCheckRejectsMissingOrWeakS3MasterKeyOutsideDevProfile() {
        contextRunner
                .withPropertyValues(
                        "spring.datasource.password=" + TestEphemeralCredentials.dbCredential(),
                        "vault.cluster.node-secret=" + TestEphemeralCredentials.nodeCredential(),
                        "vault.security.api-keys=" + TestEphemeralCredentials.clientKey(),
                        "vault.security.metadata-hmac.key=" + TestEphemeralCredentials.metadataHmacKey()
                )
                .run(context -> assertNotNull(context.getStartupFailure(),
                        "Node must reject empty VAULT_S3_MASTER_KEY outside dev profile"));

        contextRunner
                .withPropertyValues(
                        "spring.datasource.password=" + TestEphemeralCredentials.dbCredential(),
                        "vault.cluster.node-secret=" + TestEphemeralCredentials.nodeCredential(),
                        "vault.security.api-keys=" + TestEphemeralCredentials.clientKey(),
                        "vault.security.metadata-hmac.key=" + TestEphemeralCredentials.metadataHmacKey(),
                        "vault.s3.master-key=changeme"
                )
                .run(context -> assertNotNull(context.getStartupFailure(),
                        "Node must reject exposed default VAULT_S3_MASTER_KEY outside dev profile"));

        contextRunner
                .withPropertyValues(
                        "spring.datasource.password=" + TestEphemeralCredentials.dbCredential(),
                        "vault.cluster.node-secret=" + TestEphemeralCredentials.nodeCredential(),
                        "vault.security.api-keys=" + TestEphemeralCredentials.clientKey(),
                        "vault.security.metadata-hmac.key=" + TestEphemeralCredentials.metadataHmacKey(),
                        "vault.s3.master-key=hex:0123456789abcdef"
                )
                .run(context -> assertNotNull(context.getStartupFailure(),
                        "Node must reject short <256-bit VAULT_S3_MASTER_KEY outside dev profile"));
    }

    @Test
    void productionSafetyCheckStartsWithExplicitNonDefaultSecrets() {
        contextRunner
                .withPropertyValues(
                        "spring.datasource.password=" + TestEphemeralCredentials.dbCredential(),
                        "vault.cluster.node-secret=" + TestEphemeralCredentials.nodeCredential(),
                        "vault.security.api-keys=" + TestEphemeralCredentials.clientKey(),
                        "vault.security.metadata-hmac.key=" + TestEphemeralCredentials.metadataHmacKey(),
                        "vault.s3.master-key=" + TestEphemeralCredentials.metadataHmacKey()
                )
                .run(context -> assertNull(context.getStartupFailure(),
                        "Node should start cleanly when strong non-default credentials are provided"));
    }

    @Test
    void productionSafetyCheckRejectsShortSecretsAndDisabledHmacOutsideDev() {
        contextRunner
                .withPropertyValues(
                        "spring.datasource.password=short-pw",
                        "vault.cluster.node-secret=" + TestEphemeralCredentials.nodeCredential(),
                        "vault.security.api-keys=" + TestEphemeralCredentials.clientKey(),
                        "vault.security.metadata-hmac.key=" + TestEphemeralCredentials.metadataHmacKey(),
                        "vault.s3.master-key=" + TestEphemeralCredentials.metadataHmacKey()
                )
                .run(context -> assertNotNull(context.getStartupFailure(),
                        "Node must reject <16-char DB_PASSWORD outside dev profile"));

        contextRunner
                .withPropertyValues(
                        "spring.datasource.password=" + TestEphemeralCredentials.dbCredential(),
                        "vault.cluster.node-secret=" + TestEphemeralCredentials.nodeCredential(),
                        "vault.security.api-keys=" + TestEphemeralCredentials.clientKey(),
                        "vault.security.metadata-hmac.enabled=false",
                        "vault.s3.master-key=" + TestEphemeralCredentials.metadataHmacKey()
                )
                .run(context -> assertNotNull(context.getStartupFailure(),
                        "Node must reject disabled metadata HMAC outside dev without explicit break-glass flag"));
    }

    @Test
    void devProfileSuppliesDevDefaultsAndAllowsLocalStartup() {
        contextRunner
                .withPropertyValues("spring.profiles.active=dev")
                .run(context -> {
                    assertNull(context.getStartupFailure(),
                            "Dev profile should load application-dev.yml and start locally");
                    assertEquals("vault-dev-key",
                            context.getEnvironment().getProperty("vault.security.api-keys"));
                });
    }

    @Test
    void flywayDependenciesAreAlignedAndExecutableRepackageConfigured() throws Exception {
        Path pom = Path.of("pom.xml");
        if (!Files.exists(pom)) {
            pom = Path.of("vault-node", "pom.xml");
        }
        String xml = Files.readString(pom, StandardCharsets.UTF_8);
        assertFalse(xml.contains("flyway-database-postgresql"),
                "Mixed Flyway 10 flyway-database-postgresql module must not be present with Boot 3.2.4 flyway-core 9.x");
        assertTrue(xml.contains("<goal>repackage</goal>"),
                "spring-boot-maven-plugin must configure repackage execution for runnable fat JAR");
    }
}
