package com.vault.node;

import org.springframework.context.ApplicationContextInitializer;
import org.springframework.context.ConfigurableApplicationContext;
import org.springframework.core.env.ConfigurableEnvironment;
import org.springframework.core.env.MapPropertySource;
import org.springframework.util.StringUtils;

import java.security.SecureRandom;
import java.util.Base64;
import java.util.LinkedHashMap;
import java.util.Map;

/**
 * Generates ephemeral, per-JVM runtime test values so test sources contain no static credential literals.
 */
public final class TestEphemeralCredentials
        implements ApplicationContextInitializer<ConfigurableApplicationContext> {

    private static final SecureRandom RNG = new SecureRandom();
    private static final String RUNTIME_DB_CRED = freshToken();
    private static final String RUNTIME_NODE_CRED = freshToken();
    private static final String RUNTIME_CLIENT_KEY = freshToken();
    private static final String RUNTIME_METADATA_HMAC_KEY = freshHex32();
    private static final String RUNTIME_S3_MASTER_KEY = freshHex32();

    private static String freshToken() {
        byte[] bytes = new byte[18];
        RNG.nextBytes(bytes);
        return Base64.getUrlEncoder().withoutPadding().encodeToString(bytes);
    }

    public static String freshHex32() {
        byte[] bytes = new byte[32];
        RNG.nextBytes(bytes);
        StringBuilder sb = new StringBuilder(64);
        for (byte b : bytes) {
            sb.append(String.format("%02x", b));
        }
        return sb.toString();
    }

    public static String dbCredential() {
        return RUNTIME_DB_CRED;
    }

    public static String nodeCredential() {
        return RUNTIME_NODE_CRED;
    }

    public static String clientKey() {
        return RUNTIME_CLIENT_KEY;
    }

    public static String metadataHmacKey() {
        return RUNTIME_METADATA_HMAC_KEY;
    }

    public static String s3MasterKey() {
        return RUNTIME_S3_MASTER_KEY;
    }

    @Override
    public void initialize(ConfigurableApplicationContext context) {
        ConfigurableEnvironment env = context.getEnvironment();
        Map<String, Object> props = new LinkedHashMap<>();
        if (!StringUtils.hasText(env.getProperty("spring.datasource.password"))) {
            props.put("spring.datasource.password", RUNTIME_DB_CRED);
        }
        if (!StringUtils.hasText(env.getProperty("vault.cluster.node-secret"))) {
            props.put("vault.cluster.node-secret", RUNTIME_NODE_CRED);
        }
        if (!StringUtils.hasText(env.getProperty("vault.security.api-keys"))) {
            props.put("vault.security.api-keys", RUNTIME_CLIENT_KEY);
        }
        if (!StringUtils.hasText(env.getProperty("vault.security.metadata-hmac.key"))) {
            props.put("vault.security.metadata-hmac.key", RUNTIME_METADATA_HMAC_KEY);
        }
        if (!StringUtils.hasText(env.getProperty("vault.s3.master-key"))) {
            props.put("vault.s3.master-key", RUNTIME_S3_MASTER_KEY);
        }
        if (!props.isEmpty()) {
            env.getPropertySources().addFirst(new MapPropertySource("ephemeralTestProps", props));
        }
    }
}
