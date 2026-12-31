package com.vault.node.config;

import com.vault.node.security.KeyManagementProvider;
import com.vault.node.security.LocalKeyManagementProvider;
import com.vault.node.security.VaultTransitKmsProvider;
import lombok.extern.slf4j.Slf4j;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;

import java.util.Locale;

/**
 * Selects the active {@link KeyManagementProvider} backend based on {@code vault.encryption.provider}:
 * <ul>
 *   <li>{@code local} (default): AES-256-GCM master key ring configured via {@code VAULT_ENCRYPTION_MASTER_KEY}.</li>
 *   <li>{@code vault-transit}: external HashiCorp Vault Transit Secrets Engine supporting per-tenant CMEK keys.</li>
 * </ul>
 */
@Configuration
@Slf4j
public class KeyManagementConfig {

    @Bean
    public KeyManagementProvider keyManagementProvider(
            @Value("${vault.encryption.enabled:false}") boolean enabled,
            @Value("${vault.encryption.provider:local}") String provider,
            @Value("${vault.encryption.master-key-id:ek1}") String masterKeyId,
            @Value("${vault.encryption.master-key:}") String masterKey,
            @Value("${vault.encryption.verification-keys:}") String verificationKeys,
            @Value("${vault.encryption.kms.address:}") String kmsAddress,
            @Value("${vault.encryption.kms.mount:transit}") String kmsMount,
            @Value("${vault.encryption.kms.default-key-name:}") String kmsDefaultKeyName,
            @Value("${vault.encryption.kms.token:}") String kmsToken,
            @Value("${vault.encryption.kms.namespace:}") String kmsNamespace,
            @Value("${vault.encryption.kms.allow-insecure-http:false}") boolean kmsAllowInsecureHttp) {
        String normProvider = normalizeProvider(provider);
        if ("vault-transit".equals(normProvider)) {
            if (enabled) {
                log.info("Envelope encryption configured with HashiCorp Vault Transit KMS (mount='{}', defaultKey='{}').",
                        kmsMount, kmsDefaultKeyName);
            }
            return new VaultTransitKmsProvider(
                    enabled, kmsAddress, kmsMount, kmsDefaultKeyName, kmsToken, kmsNamespace, kmsAllowInsecureHttp);
        }
        return new LocalKeyManagementProvider(enabled, masterKeyId, masterKey, verificationKeys);
    }

    public static String normalizeProvider(String provider) {
        String norm = (provider == null || provider.isBlank()) ? "local" : provider.trim().toLowerCase(Locale.ROOT);
        if (!"local".equals(norm) && !"vault-transit".equals(norm)) {
            throw new IllegalStateException(
                    "Invalid vault.encryption.provider '" + provider + "'; expected 'local' or 'vault-transit'.");
        }
        return norm;
    }
}
