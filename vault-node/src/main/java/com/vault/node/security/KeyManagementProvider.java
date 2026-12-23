package com.vault.node.security;

/**
 * Pluggable Key Encryption Key (KEK) provider for envelope encryption at rest.
 * Default implementation uses locally configured AES-256-GCM master keys ({@link LocalKeyManagementProvider});
 * cloud KMS or HashiCorp Vault backends can implement this interface without changing storage framing.
 */
public interface KeyManagementProvider {

    boolean isEnabled();

    String activeKeyId();

    byte[] wrapDek(String kekId, byte[] plaintextDek, byte[] aad);

    byte[] unwrapDek(String kekId, byte[] wrappedDek, byte[] aad);
}
