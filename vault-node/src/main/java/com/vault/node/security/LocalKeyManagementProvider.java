package com.vault.node.security;

import lombok.extern.slf4j.Slf4j;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Component;
import org.springframework.util.StringUtils;

import javax.crypto.Cipher;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.SecretKeySpec;
import java.security.GeneralSecurityException;
import java.security.SecureRandom;
import java.util.Base64;
import java.util.Collections;
import java.util.HexFormat;
import java.util.LinkedHashMap;
import java.util.Map;

/**
 * AES-256-GCM local KEK provider backing {@link EnvelopeCipher} with zero-downtime key rotation
 * via {@code vault.encryption.verification-keys} ({@code keyId=key,...}).
 * Raw master keys are never logged.
 */
@Component
@Slf4j
public class LocalKeyManagementProvider implements KeyManagementProvider {

    private static final int KEY_BYTES = 32;
    private static final int IV_BYTES = 12;
    private static final int GCM_TAG_BITS = 128;
    private static final SecureRandom RNG = new SecureRandom();

    private final boolean enabled;
    private final String activeKeyId;
    private final Map<String, SecretKeySpec> keyring;

    public LocalKeyManagementProvider(
            @Value("${vault.encryption.enabled:false}") boolean enabled,
            @Value("${vault.encryption.master-key-id:ek1}") String masterKeyId,
            @Value("${vault.encryption.master-key:}") String masterKey,
            @Value("${vault.encryption.verification-keys:}") String verificationKeys) {
        validateConfiguration(enabled, masterKeyId, masterKey, verificationKeys);
        this.enabled = enabled;
        this.activeKeyId = masterKeyId == null ? "" : masterKeyId.trim();
        Map<String, SecretKeySpec> map = new LinkedHashMap<>();
        if (enabled) {
            map.put(this.activeKeyId, new SecretKeySpec(decodeKey(masterKey, "vault.encryption.master-key"), "AES"));
            if (StringUtils.hasText(verificationKeys)) {
                for (String entry : verificationKeys.split(",")) {
                    String trimmed = entry.trim();
                    if (trimmed.isEmpty()) continue;
                    int eq = trimmed.indexOf('=');
                    if (eq <= 0 || eq >= trimmed.length() - 1) {
                        throw new IllegalStateException(
                                "Invalid vault.encryption.verification-keys entry; expected keyId=key");
                    }
                    String kid = trimmed.substring(0, eq).trim();
                    String kVal = trimmed.substring(eq + 1).trim();
                    map.putIfAbsent(kid, new SecretKeySpec(decodeKey(kVal, "verification key '" + kid + "'"), "AES"));
                }
            }
            log.info("Envelope encryption at rest enabled (activeKeyId='{}', verificationKeyIds={}).",
                    this.activeKeyId, map.keySet());
        }
        this.keyring = Collections.unmodifiableMap(map);
    }

    public static void validateConfiguration(
            boolean enabled,
            String masterKeyId,
            String masterKey,
            String verificationKeys) {
        if (!enabled) {
            return;
        }
        if (!StringUtils.hasText(masterKeyId)) {
            throw new IllegalStateException(
                    "vault.encryption.enabled=true requires vault.encryption.master-key-id to be set.");
        }
        if (!StringUtils.hasText(masterKey)) {
            throw new IllegalStateException(
                    "vault.encryption.enabled=true requires vault.encryption.master-key (>= 256-bit hex or base64).");
        }
        decodeKey(masterKey, "vault.encryption.master-key");
        if (StringUtils.hasText(verificationKeys)) {
            for (String entry : verificationKeys.split(",")) {
                String trimmed = entry.trim();
                if (trimmed.isEmpty()) continue;
                int eq = trimmed.indexOf('=');
                if (eq <= 0 || eq >= trimmed.length() - 1) {
                    throw new IllegalStateException(
                            "Invalid vault.encryption.verification-keys entry; expected keyId=key");
                }
                decodeKey(trimmed.substring(eq + 1).trim(), "vault.encryption.verification-keys");
            }
        }
    }

    private static byte[] decodeKey(String raw, String propertyName) {
        String trimmed = raw.trim();
        byte[] bytes;
        if (trimmed.matches("^[0-9a-fA-F]+$") && trimmed.length() % 2 == 0) {
            bytes = HexFormat.of().parseHex(trimmed);
        } else {
            try {
                bytes = Base64.getDecoder().decode(trimmed);
            } catch (IllegalArgumentException e) {
                throw new IllegalStateException(propertyName + " must be valid hex or Base64.");
            }
        }
        if (bytes.length < KEY_BYTES) {
            throw new IllegalStateException(
                    propertyName + " must decode to at least " + KEY_BYTES + " bytes (256 bits).");
        }
        if (bytes.length > KEY_BYTES) {
            byte[] truncated = new byte[KEY_BYTES];
            System.arraycopy(bytes, 0, truncated, 0, KEY_BYTES);
            return truncated;
        }
        return bytes;
    }

    @Override
    public boolean isEnabled() {
        return enabled;
    }

    @Override
    public String activeKeyId() {
        return activeKeyId;
    }

    @Override
    public byte[] wrapDek(String kekId, byte[] plaintextDek, byte[] aad) {
        SecretKeySpec kek = keyring.get(kekId);
        if (kek == null) {
            throw new IllegalStateException("Unknown encryption KEK id: " + kekId);
        }
        byte[] iv = new byte[IV_BYTES];
        RNG.nextBytes(iv);
        try {
            Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
            cipher.init(Cipher.ENCRYPT_MODE, kek, new GCMParameterSpec(GCM_TAG_BITS, iv));
            if (aad != null && aad.length > 0) {
                cipher.updateAAD(aad);
            }
            byte[] ct = cipher.doFinal(plaintextDek);
            byte[] out = new byte[IV_BYTES + ct.length];
            System.arraycopy(iv, 0, out, 0, IV_BYTES);
            System.arraycopy(ct, 0, out, IV_BYTES, ct.length);
            return out;
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException("Failed wrapping DEK with KEK " + kekId, e);
        }
    }

    @Override
    public byte[] unwrapDek(String kekId, byte[] wrappedDek, byte[] aad) {
        SecretKeySpec kek = keyring.get(kekId);
        if (kek == null) {
            throw new IllegalStateException("Unknown encryption KEK id for decryption: " + kekId);
        }
        if (wrappedDek == null || wrappedDek.length <= IV_BYTES) {
            throw new IllegalStateException("Corrupt wrapped DEK payload");
        }
        byte[] iv = new byte[IV_BYTES];
        byte[] ct = new byte[wrappedDek.length - IV_BYTES];
        System.arraycopy(wrappedDek, 0, iv, 0, IV_BYTES);
        System.arraycopy(wrappedDek, IV_BYTES, ct, 0, ct.length);
        try {
            Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
            cipher.init(Cipher.DECRYPT_MODE, kek, new GCMParameterSpec(GCM_TAG_BITS, iv));
            if (aad != null && aad.length > 0) {
                cipher.updateAAD(aad);
            }
            return cipher.doFinal(ct);
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException("Failed unwrapping DEK with KEK " + kekId, e);
        }
    }
}
