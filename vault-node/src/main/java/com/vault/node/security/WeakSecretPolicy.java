package com.vault.node.security;

import java.util.Set;

/**
 * Shared blocklist of known exposed development/example secret literals reused across
 * startup checks, metadata HMAC validation, and S3 master-key validation.
 */
public final class WeakSecretPolicy {

    public static final int MIN_SECRET_LENGTH_OUTSIDE_DEV = 16;

    public static final Set<String> EXPOSED_DEFAULT_DB_PASSWORDS = Set.of(
            "vault_secret", "changeme", "password", "admin", "postgres", "secret"
    );

    public static final Set<String> EXPOSED_DEFAULT_NODE_SECRETS = Set.of(
            "changeme", "vault_secret", "secret", "secret123", "dev-only-node-secret"
    );

    public static final Set<String> EXPOSED_DEFAULT_API_KEYS = Set.of(
            "vault-dev-key", "test-key", "changeme", "vault-secret"
    );

    public static final Set<String> EXPOSED_DEFAULT_KEY_MATERIAL = Set.of(
            "changeme", "secret", "secret123", "vault_secret", "vault-secret",
            "password", "admin", "postgres", "test-key", "vault-dev-key",
            "dev-only-node-secret", "dev-only-hmac-key", "dev-only-s3-master-key",
            "00000000000000000000000000000000"
    );

    private WeakSecretPolicy() {}

    public static boolean isWeakKeyLiteral(String value) {
        return value != null && EXPOSED_DEFAULT_KEY_MATERIAL.contains(value.trim());
    }
}
