package com.vault.node.config;

import com.vault.node.security.MetadataIntegrityService;
import com.vault.node.security.WeakSecretPolicy;
import com.vault.node.service.S3CredentialService;
import lombok.extern.slf4j.Slf4j;
import org.springframework.beans.factory.InitializingBean;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.core.env.Environment;
import org.springframework.core.env.Profiles;
import org.springframework.stereotype.Component;
import org.springframework.util.StringUtils;

import java.util.Arrays;
import java.util.List;
import java.util.Set;

/**
 * Fails node startup if required credentials or metadata HMAC signing keys are missing,
 * weak, or use known exposed development defaults when running outside the explicit {@code dev} profile.
 */
@Slf4j
@Component
public class ProductionSafetyCheck implements InitializingBean {

    private static final Set<String> EXPOSED_DEFAULT_DB_PASSWORDS = WeakSecretPolicy.EXPOSED_DEFAULT_DB_PASSWORDS;
    private static final Set<String> EXPOSED_DEFAULT_NODE_SECRETS = WeakSecretPolicy.EXPOSED_DEFAULT_NODE_SECRETS;
    private static final Set<String> EXPOSED_DEFAULT_API_KEYS = WeakSecretPolicy.EXPOSED_DEFAULT_API_KEYS;

    private final Environment environment;
    private final String dbPassword;
    private final String nodeSecret;
    private final String previousNodeSecrets;
    private final String apiKeys;
    private final boolean metadataHmacEnabled;
    private final String metadataHmacKeyId;
    private final String metadataHmacKey;
    private final String metadataHmacVerificationKeys;
    private final String s3MasterKey;
    private final String s3MasterKeyId;
    private final String s3MasterVerificationKeys;

    public ProductionSafetyCheck(
            Environment environment,
            @Value("${spring.datasource.password:}") String dbPassword,
            @Value("${vault.cluster.node-secret:}") String nodeSecret,
            @Value("${vault.cluster.previous-node-secrets:}") String previousNodeSecrets,
            @Value("${vault.security.api-keys:}") String apiKeys,
            @Value("${vault.security.metadata-hmac.enabled:true}") boolean metadataHmacEnabled,
            @Value("${vault.security.metadata-hmac.key-id:v1}") String metadataHmacKeyId,
            @Value("${vault.security.metadata-hmac.key:}") String metadataHmacKey,
            @Value("${vault.security.metadata-hmac.verification-keys:}") String metadataHmacVerificationKeys,
            @Value("${vault.s3.master-key:}") String s3MasterKey,
            @Value("${vault.s3.master-key-id:s3k1}") String s3MasterKeyId,
            @Value("${vault.s3.master-verification-keys:}") String s3MasterVerificationKeys) {
        this.environment = environment;
        this.dbPassword = dbPassword;
        this.nodeSecret = nodeSecret;
        this.previousNodeSecrets = previousNodeSecrets;
        this.apiKeys = apiKeys;
        this.metadataHmacEnabled = metadataHmacEnabled;
        this.metadataHmacKeyId = metadataHmacKeyId;
        this.metadataHmacKey = metadataHmacKey;
        this.metadataHmacVerificationKeys = metadataHmacVerificationKeys;
        this.s3MasterKey = s3MasterKey;
        this.s3MasterKeyId = s3MasterKeyId;
        this.s3MasterVerificationKeys = s3MasterVerificationKeys;
    }

    @Override
    public void afterPropertiesSet() {
        MetadataIntegrityService.validateConfiguration(
                metadataHmacEnabled, metadataHmacKeyId, metadataHmacKey, metadataHmacVerificationKeys);

        boolean isDevProfile = environment.acceptsProfiles(Profiles.of("dev"));
        if (isDevProfile) {
            log.warn("========================================================================");
            log.warn("ACTIVE SPRING PROFILE 'dev' - Development credential defaults allowed.");
            log.warn("NEVER run the 'dev' profile against non-local or irreplaceable data.");
            log.warn("========================================================================");
            if (!StringUtils.hasText(dbPassword) || !StringUtils.hasText(nodeSecret) || !StringUtils.hasText(apiKeys)) {
                throw new IllegalStateException("Credentials must be non-empty even in dev profile.");
            }
            if (!StringUtils.hasText(s3MasterKey)) {
                log.warn("VAULT_S3_MASTER_KEY is empty in dev profile; issuing/using S3 credentials requires configuring it.");
            }
            return;
        }

        S3CredentialService.validateRequiredConfiguration(s3MasterKey, s3MasterKeyId, s3MasterVerificationKeys);

        boolean mtlsEnabled = environment.getProperty("vault.internal.mtls.enabled", Boolean.class, false);
        boolean requireMtlsOutsideDev = environment.getProperty(
                "vault.internal.mtls.require-mtls-outside-dev", Boolean.class, false);
        if (requireMtlsOutsideDev && !mtlsEnabled) {
            throw new IllegalStateException(
                    "Refusing to start outside dev profile: vault.internal.mtls.require-mtls-outside-dev=true "
                            + "requires vault.internal.mtls.enabled=true.");
        }
        if (mtlsEnabled) {
            InternalTlsConfig.validateConfiguration(
                    true,
                    environment.getProperty("vault.internal.mtls.client-auth", "need"),
                    environment.getProperty("vault.internal.mtls.key-store", ""),
                    environment.getProperty("vault.internal.mtls.trust-store", ""),
                    environment.getProperty("vault.internal.mtls.key-store-type", "PKCS12"),
                    environment.getProperty("vault.internal.mtls.trust-store-type", "PKCS12"));
        }

        boolean encEnabled = environment.getProperty("vault.encryption.enabled", Boolean.class, false);
        if (encEnabled) {
            String provider = KeyManagementConfig.normalizeProvider(
                    environment.getProperty("vault.encryption.provider", "local"));
            if ("vault-transit".equals(provider)) {
                com.vault.node.security.VaultTransitKmsProvider.validateAddress(
                        environment.getProperty("vault.encryption.kms.address", ""),
                        environment.getProperty("vault.encryption.kms.allow-insecure-http", Boolean.class, false));
                if (!StringUtils.hasText(environment.getProperty("vault.encryption.kms.default-key-name", ""))) {
                    throw new IllegalStateException(
                            "Refusing to start outside dev profile: vault.encryption.kms.default-key-name is required "
                                    + "when vault.encryption.provider=vault-transit.");
                }
                if (!StringUtils.hasText(environment.getProperty("vault.encryption.kms.token", ""))) {
                    throw new IllegalStateException(
                            "Refusing to start outside dev profile: vault.encryption.kms.token is required "
                                    + "when vault.encryption.provider=vault-transit.");
                }
            } else {
                com.vault.node.security.LocalKeyManagementProvider.validateConfiguration(
                        true,
                        environment.getProperty("vault.encryption.master-key-id", "ek1"),
                        environment.getProperty("vault.encryption.master-key", ""),
                        environment.getProperty("vault.encryption.verification-keys", ""));
            }
        }

        boolean jwtEnabled = environment.getProperty("vault.security.jwt.enabled", Boolean.class, false);
        if (jwtEnabled) {
            com.vault.node.security.JwksJwtVerifier.validateJwksUri(
                    environment.getProperty("vault.security.jwt.jwks-uri", ""),
                    environment.getProperty("vault.security.jwt.allow-insecure-http", Boolean.class, false));
            if (!StringUtils.hasText(environment.getProperty("vault.security.jwt.issuer", ""))) {
                throw new IllegalStateException(
                        "Refusing to start outside dev profile: vault.security.jwt.issuer is required when JWT auth is enabled.");
            }
        }

        if (!metadataHmacEnabled) {
            boolean allowDisabled = environment.getProperty(
                    "vault.security.metadata-hmac.allow-disabled-outside-dev", Boolean.class, false);
            if (!allowDisabled) {
                throw new IllegalStateException(
                        "Refusing to start outside dev profile: vault.security.metadata-hmac.enabled=false requires "
                                + "vault.security.metadata-hmac.allow-disabled-outside-dev=true.");
            }
            log.warn("SECURITY WARNING: Metadata HMAC integrity protection is explicitly disabled via break-glass flag.");
        }

        if (!StringUtils.hasText(dbPassword)) {
            throw new IllegalStateException(
                    "Refusing to start outside dev profile: DB_PASSWORD (spring.datasource.password) is empty.");
        }
        if (EXPOSED_DEFAULT_DB_PASSWORDS.contains(dbPassword.trim())) {
            throw new IllegalStateException(
                    "Refusing to start outside dev profile: spring.datasource.password uses a known exposed default.");
        }
        if (dbPassword.trim().length() < WeakSecretPolicy.MIN_SECRET_LENGTH_OUTSIDE_DEV) {
            throw new IllegalStateException(
                    "Refusing to start outside dev profile: DB_PASSWORD must be at least "
                            + WeakSecretPolicy.MIN_SECRET_LENGTH_OUTSIDE_DEV + " characters.");
        }

        if (!StringUtils.hasText(nodeSecret)) {
            throw new IllegalStateException(
                    "Refusing to start outside dev profile: VAULT_NODE_SECRET (vault.cluster.node-secret) is empty.");
        }
        if (EXPOSED_DEFAULT_NODE_SECRETS.contains(nodeSecret.trim())) {
            throw new IllegalStateException(
                    "Refusing to start outside dev profile: vault.cluster.node-secret uses a known exposed default.");
        }
        if (nodeSecret.trim().length() < WeakSecretPolicy.MIN_SECRET_LENGTH_OUTSIDE_DEV) {
            throw new IllegalStateException(
                    "Refusing to start outside dev profile: VAULT_NODE_SECRET must be at least "
                            + WeakSecretPolicy.MIN_SECRET_LENGTH_OUTSIDE_DEV + " characters.");
        }
        if (StringUtils.hasText(previousNodeSecrets)) {
            for (String prev : previousNodeSecrets.split(",")) {
                String trimmedPrev = prev.trim();
                if (!trimmedPrev.isEmpty() && EXPOSED_DEFAULT_NODE_SECRETS.contains(trimmedPrev)) {
                    throw new IllegalStateException(
                            "Refusing to start outside dev profile: vault.cluster.previous-node-secrets contains a known exposed default.");
                }
            }
        }

        List<String> configuredKeys = Arrays.stream((apiKeys == null ? "" : apiKeys).split(","))
                .map(String::trim)
                .filter(StringUtils::hasText)
                .toList();
        if (configuredKeys.isEmpty()) {
            throw new IllegalStateException(
                    "Refusing to start outside dev profile: VAULT_API_KEYS (vault.security.api-keys) is empty.");
        }
        for (String key : configuredKeys) {
            if (EXPOSED_DEFAULT_API_KEYS.contains(key)) {
                throw new IllegalStateException(
                        "Refusing to start outside dev profile: vault.security.api-keys contains a known exposed dev key.");
            }
            if (key.length() < WeakSecretPolicy.MIN_SECRET_LENGTH_OUTSIDE_DEV) {
                throw new IllegalStateException(
                        "Refusing to start outside dev profile: each VAULT_API_KEYS entry must be at least "
                                + WeakSecretPolicy.MIN_SECRET_LENGTH_OUTSIDE_DEV + " characters.");
            }
        }
    }
}
