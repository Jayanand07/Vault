package com.vault.node.config;

import com.vault.node.TestEphemeralCredentials;
import com.vault.node.security.KeyManagementProvider;
import com.vault.node.security.LocalKeyManagementProvider;
import com.vault.node.security.VaultTransitKmsProvider;
import org.junit.jupiter.api.Test;
import org.springframework.mock.env.MockEnvironment;

import static org.junit.jupiter.api.Assertions.*;

class KeyManagementConfigValidationTest {

    @Test
    void selectsLocalOrVaultTransitProviderAndRejectsUnknown() {
        KeyManagementConfig cfg = new KeyManagementConfig();
        KeyManagementProvider local = cfg.keyManagementProvider(
                false, "local", "ek1", "", "", "", "transit", "", "", "", false);
        assertInstanceOf(LocalKeyManagementProvider.class, local);

        KeyManagementProvider transit = cfg.keyManagementProvider(
                true, "vault-transit", "ek1", "", "",
                "https://kms.vault.example:8200", "transit", "default-key",
                TestEphemeralCredentials.freshHex32(), "", false);
        assertInstanceOf(VaultTransitKmsProvider.class, transit);
        assertEquals("default-key", transit.activeKeyId());

        assertThrows(IllegalStateException.class, () -> cfg.keyManagementProvider(
                false, "unknown-kms", "ek1", "", "", "", "transit", "", "", "", false));
    }

    @Test
    void productionSafetyCheckValidatesVaultTransitSettingsOutsideDev() {
        String dbPw = TestEphemeralCredentials.freshHex32();
        String nodeSec = TestEphemeralCredentials.freshHex32();
        String apiKey = TestEphemeralCredentials.freshHex32();
        String hmac = TestEphemeralCredentials.freshHex32();
        String s3 = TestEphemeralCredentials.freshHex32();

        MockEnvironment missingAddr = new MockEnvironment()
                .withProperty("vault.encryption.enabled", "true")
                .withProperty("vault.encryption.provider", "vault-transit")
                .withProperty("vault.encryption.kms.default-key-name", "vault-default")
                .withProperty("vault.encryption.kms.token", TestEphemeralCredentials.freshHex32());
        ProductionSafetyCheck check1 = new ProductionSafetyCheck(
                missingAddr, dbPw, nodeSec, "", apiKey, true, "v1", hmac, "", s3, "s3k1", "");
        assertThrows(IllegalStateException.class, check1::afterPropertiesSet);

        MockEnvironment insecureHttp = new MockEnvironment()
                .withProperty("vault.encryption.enabled", "true")
                .withProperty("vault.encryption.provider", "vault-transit")
                .withProperty("vault.encryption.kms.address", "http://kms.internal:8200")
                .withProperty("vault.encryption.kms.default-key-name", "vault-default")
                .withProperty("vault.encryption.kms.token", TestEphemeralCredentials.freshHex32());
        ProductionSafetyCheck check2 = new ProductionSafetyCheck(
                insecureHttp, dbPw, nodeSec, "", apiKey, true, "v1", hmac, "", s3, "s3k1", "");
        assertThrows(IllegalStateException.class, check2::afterPropertiesSet);

        MockEnvironment missingToken = new MockEnvironment()
                .withProperty("vault.encryption.enabled", "true")
                .withProperty("vault.encryption.provider", "vault-transit")
                .withProperty("vault.encryption.kms.address", "https://kms.example:8200")
                .withProperty("vault.encryption.kms.default-key-name", "vault-default");
        ProductionSafetyCheck check3 = new ProductionSafetyCheck(
                missingToken, dbPw, nodeSec, "", apiKey, true, "v1", hmac, "", s3, "s3k1", "");
        assertThrows(IllegalStateException.class, check3::afterPropertiesSet);

        MockEnvironment valid = new MockEnvironment()
                .withProperty("vault.encryption.enabled", "true")
                .withProperty("vault.encryption.provider", "vault-transit")
                .withProperty("vault.encryption.kms.address", "https://kms.example:8200")
                .withProperty("vault.encryption.kms.default-key-name", "vault-default")
                .withProperty("vault.encryption.kms.token", TestEphemeralCredentials.freshHex32());
        ProductionSafetyCheck check4 = new ProductionSafetyCheck(
                valid, dbPw, nodeSec, "", apiKey, true, "v1", hmac, "", s3, "s3k1", "");
        assertDoesNotThrow(check4::afterPropertiesSet);
    }
}
